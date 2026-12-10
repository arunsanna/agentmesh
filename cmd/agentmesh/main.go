package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/arunsanna/agentmesh/pkg/admin"
	"github.com/arunsanna/agentmesh/pkg/identity"
	"github.com/arunsanna/agentmesh/pkg/metrics"
	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/policy"
	"github.com/arunsanna/agentmesh/pkg/telemetry"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

var (
	version   = "0.3.0"
	buildTime = "unknown"
)

// DeploymentMode represents the proxy deployment architecture
type DeploymentMode string

const (
	// SidecarMode - one proxy per agent, minimal blast radius
	SidecarMode DeploymentMode = "sidecar"
	// GatewayMode - single central proxy for all agents, higher blast radius
	GatewayMode DeploymentMode = "gateway"
)

func main() {
	// CLI flags
	listenAddr := flag.String("listen", ":9090", "Address to listen on for MCP traffic")
	upstreamAddr := flag.String("upstream", "localhost:8080", "Upstream MCP server address")
	policyPath := flag.String("policies", "./policies/rego", "Path to OPA policy directory")
	metricsAddr := flag.String("metrics", ":9091", "Address for metrics/health endpoints")
	spiffeSocket := flag.String("spiffe-socket", "", "SPIFFE workload API socket path")
	enablePolicyWatch := flag.Bool("watch-policies", true, "Enable policy hot-reload")
	logLevel := flag.String("log-level", "info", "Log level (debug, info, warn, error)")
	showVersion := flag.Bool("version", false, "Show version and exit")
	mode := flag.String("mode", "sidecar", "Deployment mode: sidecar (per-agent) or gateway (central)")
	maxAgents := flag.Int("max-agents", 100, "Maximum concurrent agents (gateway mode only)")
	requireSpiffe := flag.Bool("require-spiffe", false, "Require SPIFFE identity (recommended for gateway mode, fail-closed)")
	requestTimeout := flag.Duration("request-timeout", 30*time.Second, "Timeout for individual requests (prevents slowloris)")
	maxMessageSize := flag.Int("max-message-size", defaultMaxMessageSize, "Maximum size in bytes of one JSON-RPC message; larger messages are rejected")
	registryPath := flag.String("registry", "", "Path to the agent registry JSON file (empty uses the built-in sample agents)")
	adminAddr := flag.String("admin", "", "Admin console listen address, e.g. 9443 (loopback) or 0.0.0.0:9443; empty disables it")
	adminTokenFile := flag.String("admin-token-file", "", "File holding the admin bearer token (or set AGENTMESH_ADMIN_TOKEN)")
	mtls := mtlsOptions{}
	flag.BoolVar(&mtls.Enabled, "mtls", false, "Require mutual TLS on the proxy listener; the caller's SPIFFE ID (single URI SAN of its verified client certificate) is the identity policy sees. Required in gateway mode")
	flag.StringVar(&mtls.CertFile, "mtls-cert-file", "", "Server certificate (PEM) for mutual TLS, for use without SPIRE; needs --mtls-key-file and --mtls-client-ca-file. Without these files --mtls uses the SPIFFE Workload API (--spiffe-socket)")
	flag.StringVar(&mtls.KeyFile, "mtls-key-file", "", "Server private key (PEM) for mutual TLS, paired with --mtls-cert-file")
	flag.StringVar(&mtls.ClientCAFile, "mtls-client-ca-file", "", "Trust bundle (PEM) of the authorities whose client certificates are accepted, for use without SPIRE")
	flag.StringVar(&mtls.TrustDomain, "mtls-trust-domain", "", "Only accept callers from this SPIFFE trust domain, e.g. example.org (empty accepts any trusted domain)")
	flag.BoolVar(&mtls.InsecureNoMTLS, "insecure-no-mtls", false, "Allow gateway mode without mutual TLS (callers are not authenticated; not recommended)")
	flag.Parse()
	mtls.SpiffeSocket = *spiffeSocket

	if *showVersion {
		fmt.Printf("AgentMesh v%s (built: %s)\n", version, buildTime)
		os.Exit(0)
	}

	// Configure logging
	level, err := zerolog.ParseLevel(*logLevel)
	if err != nil {
		level = zerolog.InfoLevel
	}
	zerolog.SetGlobalLevel(level)
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})

	// Validate and set deployment mode
	deployMode := SidecarMode
	if *mode == "gateway" {
		deployMode = GatewayMode
	} else if *mode != "sidecar" {
		log.Fatal().Str("mode", *mode).Msg("Invalid deployment mode (use 'sidecar' or 'gateway')")
	}

	mtlsWarning, err := validateMTLSOptions(deployMode, mtls)
	if err != nil {
		log.Fatal().Err(err).Msg("Invalid mutual TLS configuration")
	}
	if mtlsWarning != "" {
		log.Warn().Msg(mtlsWarning)
	}

	log.Info().
		Str("version", version).
		Str("mode", string(deployMode)).
		Str("listen", *listenAddr).
		Str("upstream", *upstreamAddr).
		Str("metrics", *metricsAddr).
		Int("max_agents", *maxAgents).
		Msg("Starting AgentMesh")

	// Initialize metrics
	m := metrics.GetMetrics()
	metricsServer := metrics.NewServer(*metricsAddr)
	go func() {
		if err := metricsServer.Start(); err != nil {
			log.Warn().Err(err).Msg("Metrics server stopped")
		}
	}()

	// Initialize telemetry
	shutdown, err := telemetry.InitTracer("agentmesh")
	if err != nil {
		log.Warn().Err(err).Msg("Failed to initialize telemetry, continuing without tracing")
	} else {
		defer func() { _ = shutdown(context.Background()) }()
	}

	// Initialize SPIFFE identity client
	var identityClient *identity.Client
	if *spiffeSocket != "" {
		identityClient = identity.NewClient(*spiffeSocket)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := identityClient.ConnectWithFallback(ctx); err != nil {
			log.Warn().Err(err).Msg("Failed to connect to SPIFFE, continuing without identity")
		} else {
			// Start binding cleanup routine
			identityClient.StartBindingCleanup(5 * time.Minute)
			log.Info().Msg("SPIFFE identity client initialized")
		}
		cancel()
	}

	// Load OPA policies
	policyEngine, err := policy.NewEngine(*policyPath)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to load policies")
	}
	log.Info().Str("path", *policyPath).Msg("Loaded OPA policies")

	// Register policy reload callback for metrics
	policyEngine.OnReload(func(success bool, err error) {
		m.RecordPolicyReload(success)
		if err != nil {
			log.Error().Err(err).Msg("Policy reload failed")
		}
	})

	// Start policy watching if enabled
	if *enablePolicyWatch {
		if err := policyEngine.StartWatching(); err != nil {
			log.Warn().Err(err).Msg("Failed to start policy watching")
		} else {
			defer policyEngine.StopWatching()
		}
	}

	// Load the agent registry and, if enabled, start the admin console
	stopAdmin, err := admin.Configure(admin.Options{RegistryPath: *registryPath, Addr: *adminAddr, TokenFile: *adminTokenFile}, policyEngine)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to configure agent registry or admin console")
	}
	defer stopAdmin()

	// Create MCP parser
	mcpParser := parser.NewMCPParser()

	// Validate SPIFFE requirement
	if *requireSpiffe {
		if identityClient == nil {
			log.Fatal().Msg("--require-spiffe is set but --spiffe-socket not provided")
		}
		// Check if SPIFFE is actually connected (not just mock mode)
		id, err := identityClient.GetIdentity()
		if err != nil || !id.Attested {
			log.Fatal().
				Bool("attested", id != nil && id.Attested).
				Msg("--require-spiffe is set but SPIFFE identity not available (fail-closed)")
		}
		log.Info().Str("spiffe_id", id.SPIFFEID).Msg("SPIFFE identity verified")
	}

	// Warn if gateway mode without SPIFFE
	if deployMode == GatewayMode && !*requireSpiffe {
		log.Warn().Msg("Gateway mode without --require-spiffe uses IP-based agent ID (spoofable, not recommended)")
	}

	var serverTLS *tls.Config
	if mtls.Enabled {
		serverTLS, err = buildServerTLS(mtls, identityClient)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to set up mutual TLS")
		}
		log.Info().Msg("Mutual TLS enabled on the proxy listener")
	}

	// Create proxy
	proxy := &Proxy{
		tlsConfig:      serverTLS,
		listenAddr:     *listenAddr,
		upstreamAddr:   *upstreamAddr,
		parser:         mcpParser,
		policy:         policyEngine,
		identity:       identityClient,
		metrics:        m,
		mode:           deployMode,
		maxAgents:      *maxAgents,
		requireSpiffe:  *requireSpiffe,
		requestTimeout: *requestTimeout,
		maxMessageSize: *maxMessageSize,
		agentConns:     make(map[string]int),
	}

	// Handle graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		log.Info().Msg("Shutting down...")
		_ = metricsServer.Shutdown()
		if identityClient != nil {
			_ = identityClient.Close()
		}
		cancel()
	}()

	// Start proxy
	if err := proxy.Start(ctx); err != nil {
		log.Fatal().Err(err).Msg("Proxy failed")
	}
}

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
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

// Buffer pool to reduce GC pressure - reuse 64KB buffers
var bufferPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, 65536)
		return &buf
	},
}

// getBuffer gets a buffer from the pool
func getBuffer() *[]byte {
	return bufferPool.Get().(*[]byte)
}

// putBuffer returns a buffer to the pool
func putBuffer(buf *[]byte) {
	bufferPool.Put(buf)
}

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
	registryPath := flag.String("registry", "", "Path to the agent registry JSON file (empty uses the built-in sample agents)")
	adminAddr := flag.String("admin", "", "Admin console listen address, e.g. 9443 (loopback) or 0.0.0.0:9443; empty disables it")
	adminTokenFile := flag.String("admin-token-file", "", "File holding the admin bearer token (or set AGENTMESH_ADMIN_TOKEN)")
	flag.Parse()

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

	// Create upstream connection pool (10 connections)
	upstreamPool := NewUpstreamPool(*upstreamAddr, 10)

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

	// Create proxy
	proxy := &Proxy{
		listenAddr:     *listenAddr,
		upstreamAddr:   *upstreamAddr,
		upstreamPool:   upstreamPool,
		parser:         mcpParser,
		policy:         policyEngine,
		identity:       identityClient,
		metrics:        m,
		mode:           deployMode,
		maxAgents:      *maxAgents,
		requireSpiffe:  *requireSpiffe,
		requestTimeout: *requestTimeout,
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

// UpstreamPool manages a pool of connections to the upstream MCP server
type UpstreamPool struct {
	addr     string
	conns    chan net.Conn
	maxConns int
}

// NewUpstreamPool creates a connection pool
func NewUpstreamPool(addr string, maxConns int) *UpstreamPool {
	return &UpstreamPool{
		addr:     addr,
		conns:    make(chan net.Conn, maxConns),
		maxConns: maxConns,
	}
}

// Get retrieves a connection from the pool or creates a new one
func (p *UpstreamPool) Get() (net.Conn, error) {
	select {
	case conn := <-p.conns:
		// Return pooled connection directly
		// If connection is dead, the actual write/read will fail and caller can retry
		return conn, nil
	default:
		// Pool empty, create new connection
		return net.Dial("tcp", p.addr)
	}
}

// Put returns a connection to the pool
func (p *UpstreamPool) Put(conn net.Conn) {
	select {
	case p.conns <- conn:
		// Connection returned to pool
	default:
		// Pool full, close connection
		_ = conn.Close()
	}
}

// Proxy handles MCP traffic interception and policy enforcement
type Proxy struct {
	listenAddr     string
	upstreamAddr   string
	upstreamPool   *UpstreamPool
	parser         *parser.MCPParser
	policy         *policy.Engine
	identity       *identity.Client
	metrics        *metrics.Metrics
	mode           DeploymentMode
	maxAgents      int
	requireSpiffe  bool                // Require SPIFFE for identity (fail-closed)
	requestTimeout time.Duration       // Timeout for individual requests
	agentConns     map[string]int      // Track connections per agent (gateway mode)
	agentMu        sync.RWMutex        // Mutex for agentConns map
}

// Start begins listening for connections
func (p *Proxy) Start(ctx context.Context) error {
	listener, err := net.Listen("tcp", p.listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen: %w", err)
	}
	defer func() { _ = listener.Close() }()

	log.Info().Str("addr", p.listenAddr).Msg("Listening for connections")

	// Accept connections until context is cancelled
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				log.Error().Err(err).Msg("Failed to accept connection")
				continue
			}
		}

		go p.handleConnection(ctx, conn)
	}
}

func (p *Proxy) handleConnection(ctx context.Context, clientConn net.Conn) {
	defer func() { _ = clientConn.Close() }()

	clientAddr := clientConn.RemoteAddr().String()
	agentID := p.extractAgentID(clientAddr)

	// Gateway mode: track and limit agent connections
	if p.mode == GatewayMode {
		if !p.registerAgent(agentID) {
			log.Warn().
				Str("agent", agentID).
				Int("max_agents", p.maxAgents).
				Msg("Connection rejected: max agents limit reached")
			p.sendConnectionError(clientConn, "max_agents_exceeded")
			return
		}
		defer p.unregisterAgent(agentID)

		log.Info().
			Str("agent", agentID).
			Int("active_agents", p.activeAgentCount()).
			Msg("Gateway: agent connected")
	}

	// Record connection metrics
	if p.metrics != nil {
		p.metrics.RecordConnection()
		defer p.metrics.RecordConnectionClosed()
	}

	log.Debug().
		Str("client", clientAddr).
		Str("mode", string(p.mode)).
		Msg("New connection")

	// Get connection from pool (or create new one)
	upstreamConn, err := p.upstreamPool.Get()
	if err != nil {
		log.Error().Err(err).Msg("Failed to connect to upstream")
		if p.metrics != nil {
			p.metrics.SetUpstreamHealth(false)
		}
		return
	}
	// Return connection to pool when done (instead of closing)
	defer p.upstreamPool.Put(upstreamConn)

	if p.metrics != nil {
		p.metrics.SetUpstreamHealth(true)
	}

	// Bidirectional proxy with interception
	errCh := make(chan error, 2)

	// Client -> Upstream (with policy enforcement)
	go func() {
		errCh <- p.proxyWithPolicy(ctx, clientConn, upstreamConn, agentID)
	}()

	// Upstream -> Client (with response inspection)
	go func() {
		errCh <- p.proxyWithResponseInspection(ctx, upstreamConn, clientConn, agentID)
	}()

	// Wait for either direction to complete
	if err := <-errCh; err != nil {
		log.Debug().Err(err).Msg("Proxy connection closed")
	}
}

// Gateway mode: agent connection tracking

func (p *Proxy) extractAgentID(addr string) string {
	// In sidecar mode, agent ID is always "local"
	if p.mode == SidecarMode {
		return "local"
	}

	// In gateway mode, prefer SPIFFE identity over IP-based ID
	if p.identity != nil {
		id, err := p.identity.GetIdentity()
		if err == nil && id.Attested {
			log.Debug().Str("spiffe_id", id.SPIFFEID).Msg("Using SPIFFE identity for agent ID")
			return id.SPIFFEID
		}
		// SPIFFE not available
		if p.requireSpiffe {
			// Should never reach here due to startup validation, but be safe
			log.Error().Msg("SPIFFE required but not available for connection (fail-closed)")
			return "" // Will cause connection rejection
		}
		log.Warn().Str("addr", addr).Msg("SPIFFE not attested, falling back to IP-based agent ID (not secure)")
	}

	// Fallback to IP-based ID (only if SPIFFE not required)
	host, _, _ := net.SplitHostPort(addr)
	if host == "" {
		return addr
	}
	return host
}

func (p *Proxy) registerAgent(agentID string) bool {
	p.agentMu.Lock()
	defer p.agentMu.Unlock()

	// Check if we've reached max unique agents
	if len(p.agentConns) >= p.maxAgents {
		// Allow if agent already registered (multiple connections from same agent)
		if _, exists := p.agentConns[agentID]; !exists {
			return false
		}
	}

	p.agentConns[agentID]++
	return true
}

func (p *Proxy) unregisterAgent(agentID string) {
	p.agentMu.Lock()
	defer p.agentMu.Unlock()

	if count, exists := p.agentConns[agentID]; exists {
		if count <= 1 {
			delete(p.agentConns, agentID)
		} else {
			p.agentConns[agentID] = count - 1
		}
	}
}

func (p *Proxy) activeAgentCount() int {
	p.agentMu.RLock()
	defer p.agentMu.RUnlock()
	return len(p.agentConns)
}

func (p *Proxy) sendConnectionError(conn net.Conn, reason string) {
	response := fmt.Sprintf(`{"jsonrpc":"2.0","error":{"code":-32003,"message":"Connection rejected: %s"},"id":null}`, reason)
	if _, err := conn.Write([]byte(response)); err != nil {
		log.Error().Err(err).Str("reason", reason).Msg("Failed to send connection error response")
	}
}

func (p *Proxy) proxyWithPolicy(ctx context.Context, src, dst net.Conn, agentID string) error {
	bufPtr := getBuffer()
	defer putBuffer(bufPtr)
	buf := *bufPtr
	for {
		// Set read deadline to prevent slowloris attacks
		if p.requestTimeout > 0 {
			if err := src.SetReadDeadline(time.Now().Add(p.requestTimeout)); err != nil {
				log.Debug().Err(err).Msg("Failed to set read deadline")
			}
		}

		n, err := src.Read(buf)
		if err != nil {
			// Check if it's a timeout error
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				log.Debug().Str("agent", agentID).Msg("Connection read timeout (slowloris protection)")
			}
			return err
		}

		data := buf[:n]

		// Parse MCP message
		msg, parseErr := p.parser.Parse(data)
		if parseErr != nil {
			log.Debug().Err(parseErr).Msg("Failed to parse as MCP, passing through")
			_, writeErr := dst.Write(data)
			if writeErr != nil {
				return writeErr
			}
			continue
		}

		// Check policy
		if msg.IsToolCall() {
			start := time.Now()

			// Build identity context for policy evaluation
			var identityCtx map[string]interface{}
			if p.identity != nil {
				agentIdentity, err := p.identity.GetIdentity()
				if err == nil && agentIdentity != nil {
					identityCtx = map[string]interface{}{
						"spiffe_id":    agentIdentity.SPIFFEID,
						"trust_domain": agentIdentity.TrustDomain,
						"workload_id":  agentIdentity.WorkloadID,
						"attested":     agentIdentity.Attested,
					}
					// Add user binding if exists
					if binding, ok := p.identity.GetBinding(agentIdentity.WorkloadID); ok {
						identityCtx["user_id"] = binding.UserID
						identityCtx["permissions"] = binding.Permissions
					}
				}
			}

			decision, evalErr := p.policy.EvaluateWithIdentity(ctx, msg, identityCtx)
			evalDuration := time.Since(start)

			toolName := msg.ToolName()

			// Gateway mode: include agent ID in logs for traceability
			logEvent := log.With().
				Str("tool", toolName).
				Str("mode", string(p.mode))
			if p.mode == GatewayMode {
				logEvent = logEvent.Str("agent", agentID)
			}
			logger := logEvent.Logger()

			if evalErr != nil {
				logger.Error().Err(evalErr).Msg("Policy evaluation failed")
				// Record metrics
				if p.metrics != nil {
					p.metrics.RecordRequest("tools/call", "error", evalDuration)
					p.metrics.RecordToolCall(toolName, false, "evaluation_error")
				}
				// Fail closed - deny on error
				p.sendDeny(src, msg, "policy evaluation error")
				continue
			}

			// Record policy decision metrics
			if p.metrics != nil {
				decisionStr := "deny"
				if decision.Allow {
					decisionStr = "allow"
				}
				p.metrics.RecordPolicyDecision(decisionStr, "default", evalDuration)
			}

			if !decision.Allow {
				logger.Warn().
					Str("reason", decision.Reason).
					Msg("Tool call DENIED")

				// Record metrics
				if p.metrics != nil {
					p.metrics.RecordRequest("tools/call", "denied", evalDuration)
					p.metrics.RecordToolCall(toolName, false, decision.Reason)

					// Check for attack patterns
					if isAttackReason(decision.Reason) {
						p.metrics.RecordAttack(decision.Reason)
					}
				}

				p.sendDeny(src, msg, decision.Reason)
				continue
			}

			logger.Info().Msg("Tool call ALLOWED")

			// Record metrics
			if p.metrics != nil {
				p.metrics.RecordRequest("tools/call", "allowed", evalDuration)
				p.metrics.RecordToolCall(toolName, true, "")
			}
		}

		// Forward allowed request
		_, writeErr := dst.Write(data)
		if writeErr != nil {
			return writeErr
		}
	}
}

// isAttackReason checks if the deny reason indicates an attack
func isAttackReason(reason string) bool {
	attackPatterns := []string{
		"sql_injection",
		"path_traversal",
		"command_injection",
		"jailbreak",
		"prompt_injection",
		"data_exfiltration",
		"sandbox_escape",
	}
	for _, pattern := range attackPatterns {
		if containsIgnoreCase(reason, pattern) {
			return true
		}
	}
	return false
}

// containsIgnoreCase checks if s contains substr (case-insensitive)
// Uses strings.Contains with pre-lowercased patterns for efficiency
func containsIgnoreCase(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

func (p *Proxy) proxyWithResponseInspection(ctx context.Context, src, dst net.Conn, agentID string) error {
	bufPtr := getBuffer()
	defer putBuffer(bufPtr)
	buf := *bufPtr
	for {
		n, err := src.Read(buf)
		if err != nil {
			return err
		}

		data := buf[:n]

		// Parse MCP response
		msg, parseErr := p.parser.Parse(data)
		if parseErr != nil {
			log.Debug().Err(parseErr).Msg("Failed to parse as MCP response, passing through")
			_, writeErr := dst.Write(data)
			if writeErr != nil {
				return writeErr
			}
			continue
		}

		// Check if this is a response (has result or error field)
		if len(msg.Result) > 0 || msg.Error != nil {
			start := time.Now()

			// Build input for OPA response inspection
			responseInput := map[string]interface{}{
				"method":        "response/inspect",
				"response_size": len(data),
			}

			// Add result data if present
			if len(msg.Result) > 0 {
				var result interface{}
				if json.Unmarshal(msg.Result, &result) == nil {
					responseInput["result"] = result
				}
			}

			// Add error data if present
			if msg.Error != nil {
				responseInput["error"] = map[string]interface{}{
					"code":    msg.Error.Code,
					"message": msg.Error.Message,
					"data":    msg.Error.Data,
				}
			}

			// Evaluate OPA policy on response
			decision, evalErr := p.policy.EvaluateRaw(ctx, responseInput)
			evalDuration := time.Since(start)

			// Gateway mode: include agent ID in logs
			logEvent := log.With().
				Str("type", "response").
				Str("mode", string(p.mode))
			if p.mode == GatewayMode {
				logEvent = logEvent.Str("agent", agentID)
			}
			logger := logEvent.Logger()

			if evalErr != nil {
				logger.Error().Err(evalErr).Msg("Response policy evaluation failed")
				// Record metrics
				if p.metrics != nil {
					p.metrics.RecordRequest("response/inspect", "error", evalDuration)
				}
				// Fail closed - block response on evaluation error
				p.sendGenericError(dst, "response inspection error")
				continue
			}

			// Record policy decision metrics
			if p.metrics != nil {
				decisionStr := "deny"
				if decision.Allow {
					decisionStr = "allow"
				}
				p.metrics.RecordPolicyDecision(decisionStr, "response", evalDuration)
			}

			if !decision.Allow {
				logger.Warn().
					Str("reason", decision.Reason).
					Msg("Response BLOCKED")

				// Record metrics
				if p.metrics != nil {
					p.metrics.RecordRequest("response/inspect", "denied", evalDuration)

					// Check for exfiltration patterns
					if isAttackReason(decision.Reason) {
						p.metrics.RecordAttack(decision.Reason)
					}
				}

				p.sendGenericError(dst, decision.Reason)
				continue
			}

			logger.Debug().Msg("Response ALLOWED")

			// Record metrics
			if p.metrics != nil {
				p.metrics.RecordRequest("response/inspect", "allowed", evalDuration)
			}
		}

		// Forward allowed response
		_, writeErr := dst.Write(data)
		if writeErr != nil {
			return writeErr
		}
	}
}

func (p *Proxy) sendDeny(conn net.Conn, msg *parser.MCPMessage, reason string) {
	response := msg.CreateErrorResponse(-32000, fmt.Sprintf("Access denied: %s", reason))
	if _, err := conn.Write(response); err != nil {
		log.Error().Err(err).Str("reason", reason).Msg("Failed to send deny response")
	}
}

func (p *Proxy) sendGenericError(conn net.Conn, reason string) {
	response := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      nil,
		"error": map[string]interface{}{
			"code":    -32001,
			"message": fmt.Sprintf("Response blocked: %s", reason),
		},
	}
	data, err := json.Marshal(response)
	if err != nil {
		log.Error().Err(err).Str("reason", reason).Msg("Failed to marshal error response")
		return
	}
	if _, err := conn.Write(data); err != nil {
		log.Error().Err(err).Str("reason", reason).Msg("Failed to send generic error response")
	}
}

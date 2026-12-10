package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/arunsanna/agentmesh/pkg/identity"
	"github.com/arunsanna/agentmesh/pkg/metrics"
	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/policy"
	"github.com/rs/zerolog/log"
)

// Proxy handles MCP traffic interception and policy enforcement
type Proxy struct {
	listenAddr     string
	upstreamAddr   string
	parser         *parser.MCPParser
	policy         *policy.Engine
	identity       *identity.Client
	metrics        *metrics.Metrics
	mode           DeploymentMode
	maxAgents      int
	requireSpiffe  bool           // Require SPIFFE for identity (fail-closed)
	requestTimeout time.Duration  // Timeout for individual requests
	maxMessageSize int            // Maximum size of one JSON-RPC message in bytes
	agentConns     map[string]int // Track connections per agent (gateway mode)
	agentMu        sync.RWMutex   // Mutex for agentConns map
	tlsConfig      *tls.Config    // Mutual TLS on the listener; nil leaves it plain TCP
}

// callerKey carries the verified caller identity in a connection's context.
type callerKey struct{}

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

	// Mutual TLS: the caller is the SPIFFE ID of its verified certificate.
	// A client that fails the handshake never reaches policy or the upstream.
	if p.tlsConfig != nil {
		tlsConn, caller, err := p.handshake(ctx, clientConn)
		if err != nil {
			return
		}
		clientConn = tlsConn
		defer func() { _ = clientConn.Close() }()
		agentID = caller.SPIFFEID
		ctx = context.WithValue(ctx, callerKey{}, caller)
	}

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

	// Every client connection owns its upstream connection; it is never
	// shared with or reused by another client.
	upstreamConn, err := net.DialTimeout("tcp", p.upstreamAddr, 10*time.Second)
	if err != nil {
		log.Error().Err(err).Msg("Failed to connect to upstream")
		if p.metrics != nil {
			p.metrics.SetUpstreamHealth(false)
		}
		return
	}
	defer func() { _ = upstreamConn.Close() }()

	if p.metrics != nil {
		p.metrics.SetUpstreamHealth(true)
	}

	// When either direction ends (or the proxy shuts down) both connections
	// are closed, which unblocks the other direction.
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(connCtx, func() {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Upstream (with policy enforcement)
	go func() {
		defer wg.Done()
		defer cancel()
		// The loop only ends with an error (EOF, timeout, closed connection)
		err := p.proxyWithPolicy(connCtx, clientConn, upstreamConn, agentID)
		log.Debug().Err(err).Msg("Client direction closed")
	}()

	// Upstream -> Client (with response inspection)
	go func() {
		defer wg.Done()
		defer cancel()
		err := p.proxyWithResponseInspection(connCtx, upstreamConn, clientConn, agentID)
		log.Debug().Err(err).Msg("Upstream direction closed")
	}()

	// Both goroutines have exited before the handler returns.
	wg.Wait()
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

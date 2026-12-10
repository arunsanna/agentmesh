// Package metrics provides Prometheus metrics for AgentMesh
package metrics

import (
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"
)

// Label sanitization constants to prevent cardinality explosion
const (
	maxLabelLength       = 64
	maxUniqueToolNames   = 1000
	unknownToolLabel     = "_unknown_"
)

var (
	// validLabelChars allows only alphanumeric, underscore, and dash
	validLabelChars = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

	// knownTools tracks seen tool names to prevent unbounded cardinality
	knownTools   = make(map[string]bool)
	knownToolsMu sync.RWMutex
)

var (
	once     sync.Once
	instance *Metrics
)

// Metrics holds all Prometheus metrics for AgentMesh
type Metrics struct {
	// Request metrics
	RequestsTotal   *prometheus.CounterVec
	RequestDuration *prometheus.HistogramVec

	// Policy metrics
	PolicyDecisions     *prometheus.CounterVec
	PolicyEvalDuration  *prometheus.HistogramVec
	PolicyReloads       prometheus.Counter
	PolicyReloadErrors  prometheus.Counter

	// Tool call metrics
	ToolCallsTotal   *prometheus.CounterVec
	ToolCallsBlocked *prometheus.CounterVec
	ToolCallsAllowed *prometheus.CounterVec

	// Attack metrics
	AttacksDetected *prometheus.CounterVec

	// Messages rejected by the proxy before any policy decision (unparseable,
	// oversize or badly framed), by direction and reason
	MessagesRejected *prometheus.CounterVec

	// Client connections refused at the mutual TLS handshake, by reason
	MTLSRefused *prometheus.CounterVec

	// Identity metrics
	ActiveBindings  prometheus.Gauge
	BindingsCreated prometheus.Counter
	BindingsExpired prometheus.Counter

	// Connection metrics
	ActiveConnections prometheus.Gauge
	ConnectionsTotal  prometheus.Counter

	// Health metrics
	UpstreamHealth prometheus.Gauge
}

// GetMetrics returns the singleton metrics instance
func GetMetrics() *Metrics {
	once.Do(func() {
		instance = newMetrics()
	})
	return instance
}

func newMetrics() *Metrics {
	return &Metrics{
		RequestsTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "agentmesh_requests_total",
				Help: "Total number of MCP requests processed",
			},
			[]string{"method", "status"},
		),

		RequestDuration: promauto.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "agentmesh_request_duration_seconds",
				Help:    "Request processing duration in seconds",
				Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1},
			},
			[]string{"method"},
		),

		PolicyDecisions: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "agentmesh_policy_decisions_total",
				Help: "Total number of policy decisions",
			},
			[]string{"decision", "policy"},
		),

		PolicyEvalDuration: promauto.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "agentmesh_policy_eval_duration_seconds",
				Help:    "Policy evaluation duration in seconds",
				Buckets: []float64{.0001, .0005, .001, .005, .01, .025, .05},
			},
			[]string{"policy"},
		),

		PolicyReloads: promauto.NewCounter(
			prometheus.CounterOpts{
				Name: "agentmesh_policy_reloads_total",
				Help: "Total number of policy reloads",
			},
		),

		PolicyReloadErrors: promauto.NewCounter(
			prometheus.CounterOpts{
				Name: "agentmesh_policy_reload_errors_total",
				Help: "Total number of policy reload errors",
			},
		),

		ToolCallsTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "agentmesh_tool_calls_total",
				Help: "Total number of tool calls",
			},
			[]string{"tool"},
		),

		ToolCallsBlocked: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "agentmesh_tool_calls_blocked_total",
				Help: "Total number of blocked tool calls",
			},
			[]string{"tool", "reason"},
		),

		ToolCallsAllowed: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "agentmesh_tool_calls_allowed_total",
				Help: "Total number of allowed tool calls",
			},
			[]string{"tool"},
		),

		AttacksDetected: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "agentmesh_attacks_detected_total",
				Help: "Total number of attacks detected",
			},
			[]string{"attack_type"},
		),

		MessagesRejected: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "agentmesh_messages_rejected_total",
				Help: "Total number of messages rejected before policy evaluation",
			},
			[]string{"direction", "reason"},
		),

		MTLSRefused: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "agentmesh_mtls_refused_total",
				Help: "Total number of client connections refused at the mutual TLS handshake",
			},
			[]string{"reason"},
		),

		ActiveBindings: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "agentmesh_active_bindings",
				Help: "Number of active user-agent bindings",
			},
		),

		BindingsCreated: promauto.NewCounter(
			prometheus.CounterOpts{
				Name: "agentmesh_bindings_created_total",
				Help: "Total number of bindings created",
			},
		),

		BindingsExpired: promauto.NewCounter(
			prometheus.CounterOpts{
				Name: "agentmesh_bindings_expired_total",
				Help: "Total number of expired bindings",
			},
		),

		ActiveConnections: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "agentmesh_active_connections",
				Help: "Number of active connections",
			},
		),

		ConnectionsTotal: promauto.NewCounter(
			prometheus.CounterOpts{
				Name: "agentmesh_connections_total",
				Help: "Total number of connections",
			},
		),

		UpstreamHealth: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "agentmesh_upstream_health",
				Help: "Upstream server health (1=healthy, 0=unhealthy)",
			},
		),
	}
}

// RecordRequest records a request metric
func (m *Metrics) RecordRequest(method, status string, duration time.Duration) {
	m.RequestsTotal.WithLabelValues(method, status).Inc()
	m.RequestDuration.WithLabelValues(method).Observe(duration.Seconds())
}

// RecordPolicyDecision records a policy decision
func (m *Metrics) RecordPolicyDecision(decision, policy string, duration time.Duration) {
	m.PolicyDecisions.WithLabelValues(decision, policy).Inc()
	m.PolicyEvalDuration.WithLabelValues(policy).Observe(duration.Seconds())
}

// sanitizeLabel sanitizes a label value to prevent cardinality explosion
// - Replaces invalid characters with underscore
// - Truncates to maxLabelLength
// - Applies cardinality limit for tool names
func sanitizeLabel(label string, applyCardinalityLimit bool) string {
	// Replace invalid characters
	sanitized := validLabelChars.ReplaceAllString(label, "_")

	// Truncate if too long
	if len(sanitized) > maxLabelLength {
		sanitized = sanitized[:maxLabelLength]
	}

	// Apply cardinality limit for tool names
	if applyCardinalityLimit {
		knownToolsMu.RLock()
		exists := knownTools[sanitized]
		count := len(knownTools)
		knownToolsMu.RUnlock()

		if !exists {
			if count >= maxUniqueToolNames {
				// Cardinality limit reached, use unknown label
				log.Warn().Str("tool", label).Msg("Tool name cardinality limit reached, using unknown label")
				return unknownToolLabel
			}
			// Add new tool name
			knownToolsMu.Lock()
			knownTools[sanitized] = true
			knownToolsMu.Unlock()
		}
	}

	return sanitized
}

// RecordToolCall records a tool call
func (m *Metrics) RecordToolCall(tool string, allowed bool, reason string) {
	sanitizedTool := sanitizeLabel(tool, true)        // Apply cardinality limit
	sanitizedReason := sanitizeLabel(reason, false)   // No cardinality limit for reasons

	m.ToolCallsTotal.WithLabelValues(sanitizedTool).Inc()
	if allowed {
		m.ToolCallsAllowed.WithLabelValues(sanitizedTool).Inc()
	} else {
		m.ToolCallsBlocked.WithLabelValues(sanitizedTool, sanitizedReason).Inc()
	}
}

// RecordAttack records a detected attack
func (m *Metrics) RecordAttack(attackType string) {
	sanitizedType := sanitizeLabel(attackType, false)
	m.AttacksDetected.WithLabelValues(sanitizedType).Inc()
}

// RecordMessageRejected records a message dropped before policy evaluation.
// direction is "client" or "upstream"; reason is a short fixed label.
func (m *Metrics) RecordMessageRejected(direction, reason string) {
	m.MessagesRejected.WithLabelValues(direction, reason).Inc()
}

// RecordMTLSRefused records a connection refused at the mutual TLS handshake.
// reason is a short fixed label.
func (m *Metrics) RecordMTLSRefused(reason string) {
	m.MTLSRefused.WithLabelValues(reason).Inc()
}

// RecordPolicyReload records a policy reload
func (m *Metrics) RecordPolicyReload(success bool) {
	m.PolicyReloads.Inc()
	if !success {
		m.PolicyReloadErrors.Inc()
	}
}

// SetActiveBindings sets the number of active bindings
func (m *Metrics) SetActiveBindings(count int) {
	m.ActiveBindings.Set(float64(count))
}

// RecordBindingCreated records a binding creation
func (m *Metrics) RecordBindingCreated() {
	m.BindingsCreated.Inc()
}

// RecordBindingExpired records a binding expiration
func (m *Metrics) RecordBindingExpired() {
	m.BindingsExpired.Inc()
}

// RecordConnection records a new connection
func (m *Metrics) RecordConnection() {
	m.ConnectionsTotal.Inc()
	m.ActiveConnections.Inc()
}

// RecordConnectionClosed records a closed connection
func (m *Metrics) RecordConnectionClosed() {
	m.ActiveConnections.Dec()
}

// SetUpstreamHealth sets the upstream health status
func (m *Metrics) SetUpstreamHealth(healthy bool) {
	if healthy {
		m.UpstreamHealth.Set(1)
	} else {
		m.UpstreamHealth.Set(0)
	}
}

// Server provides an HTTP server for metrics
type Server struct {
	addr   string
	server *http.Server
}

// NewServer creates a new metrics server
func NewServer(addr string) *Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Ready"))
	})

	return &Server{
		addr: addr,
		server: &http.Server{
			Addr:    addr,
			Handler: mux,
		},
	}
}

// Start starts the metrics server
func (s *Server) Start() error {
	log.Info().Str("addr", s.addr).Msg("Starting metrics server")
	return s.server.ListenAndServe()
}

// Shutdown gracefully shuts down the metrics server
func (s *Server) Shutdown() error {
	return s.server.Close()
}

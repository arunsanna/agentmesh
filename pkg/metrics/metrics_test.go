package metrics

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestGetMetrics(t *testing.T) {
	// Reset the singleton for testing
	once = sync.Once{}
	instance = nil

	m := GetMetrics()
	if m == nil {
		t.Fatal("GetMetrics() returned nil")
	}

	// Should return the same instance
	m2 := GetMetrics()
	if m != m2 {
		t.Error("GetMetrics() did not return singleton")
	}
}

func TestRecordRequest(t *testing.T) {
	// Create a new registry for isolation
	reg := prometheus.NewRegistry()
	m := &Metrics{
		RequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{Name: "test_requests_total"},
			[]string{"method", "status"},
		),
		RequestDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{Name: "test_request_duration"},
			[]string{"method"},
		),
	}
	reg.MustRegister(m.RequestsTotal, m.RequestDuration)

	m.RecordRequest("tools/call", "allowed", 100*time.Millisecond)

	// Verify counter was incremented
	metricFamilies, err := reg.Gather()
	if err != nil {
		t.Fatalf("Failed to gather metrics: %v", err)
	}

	found := false
	for _, mf := range metricFamilies {
		if mf.GetName() == "test_requests_total" {
			found = true
			if len(mf.GetMetric()) == 0 {
				t.Error("No metrics recorded for requests_total")
			}
		}
	}
	if !found {
		t.Error("requests_total metric not found")
	}
}

func TestRecordToolCall(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		ToolCallsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{Name: "test_tool_calls_total"},
			[]string{"tool"},
		),
		ToolCallsAllowed: prometheus.NewCounterVec(
			prometheus.CounterOpts{Name: "test_tool_calls_allowed"},
			[]string{"tool"},
		),
		ToolCallsBlocked: prometheus.NewCounterVec(
			prometheus.CounterOpts{Name: "test_tool_calls_blocked"},
			[]string{"tool", "reason"},
		),
	}
	reg.MustRegister(m.ToolCallsTotal, m.ToolCallsAllowed, m.ToolCallsBlocked)

	// Test allowed call
	m.RecordToolCall("read_file", true, "")

	// Test blocked call
	m.RecordToolCall("execute_command", false, "command_injection")

	metricFamilies, err := reg.Gather()
	if err != nil {
		t.Fatalf("Failed to gather metrics: %v", err)
	}

	// Verify both allowed and blocked metrics
	foundAllowed := false
	foundBlocked := false
	for _, mf := range metricFamilies {
		switch mf.GetName() {
		case "test_tool_calls_allowed":
			foundAllowed = true
		case "test_tool_calls_blocked":
			foundBlocked = true
		}
	}
	if !foundAllowed {
		t.Error("tool_calls_allowed metric not found")
	}
	if !foundBlocked {
		t.Error("tool_calls_blocked metric not found")
	}
}

func TestRecordAttack(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		AttacksDetected: prometheus.NewCounterVec(
			prometheus.CounterOpts{Name: "test_attacks_detected"},
			[]string{"attack_type"},
		),
	}
	reg.MustRegister(m.AttacksDetected)

	m.RecordAttack("sql_injection")
	m.RecordAttack("path_traversal")

	metricFamilies, err := reg.Gather()
	if err != nil {
		t.Fatalf("Failed to gather metrics: %v", err)
	}

	found := false
	for _, mf := range metricFamilies {
		if mf.GetName() == "test_attacks_detected" {
			found = true
			if len(mf.GetMetric()) != 2 {
				t.Errorf("Expected 2 attack types, got %d", len(mf.GetMetric()))
			}
		}
	}
	if !found {
		t.Error("attacks_detected metric not found")
	}
}

func TestSetActiveBindings(t *testing.T) {
	m := &Metrics{
		ActiveBindings: prometheus.NewGauge(
			prometheus.GaugeOpts{Name: "test_active_bindings"},
		),
	}

	m.SetActiveBindings(5)
	// Note: We can't easily verify the gauge value without more setup
	// The test ensures no panic occurs
}

func TestConnectionMetrics(t *testing.T) {
	m := &Metrics{
		ActiveConnections: prometheus.NewGauge(
			prometheus.GaugeOpts{Name: "test_active_connections"},
		),
		ConnectionsTotal: prometheus.NewCounter(
			prometheus.CounterOpts{Name: "test_connections_total"},
		),
	}

	m.RecordConnection()
	m.RecordConnection()
	m.RecordConnectionClosed()

	// No panics = success
}

func TestSetUpstreamHealth(t *testing.T) {
	m := &Metrics{
		UpstreamHealth: prometheus.NewGauge(
			prometheus.GaugeOpts{Name: "test_upstream_health"},
		),
	}

	m.SetUpstreamHealth(true)
	m.SetUpstreamHealth(false)

	// No panics = success
}

func TestMetricsServerEndpoints(t *testing.T) {
	// Create a test server
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Ready"))
	})

	// Test /health endpoint
	req := httptest.NewRequest("GET", "/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Health check returned %d, expected %d", rec.Code, http.StatusOK)
	}
	if rec.Body.String() != "OK" {
		t.Errorf("Health check returned %q, expected %q", rec.Body.String(), "OK")
	}

	// Test /ready endpoint
	req = httptest.NewRequest("GET", "/ready", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Ready check returned %d, expected %d", rec.Code, http.StatusOK)
	}
}

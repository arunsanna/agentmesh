package identity

import (
	"context"
	"testing"
	"time"
)

func TestNewClient(t *testing.T) {
	client := NewClient("/tmp/spire.sock")
	if client == nil {
		t.Fatal("NewClient returned nil")
	}
	if client.socketPath != "/tmp/spire.sock" {
		t.Errorf("Expected socket path /tmp/spire.sock, got %s", client.socketPath)
	}
	if client.bindings == nil {
		t.Error("Bindings map not initialized")
	}
	if client.cleanupDone == nil {
		t.Error("cleanupDone channel not initialized")
	}
}

func TestConnectWithFallback(t *testing.T) {
	client := NewClient("")

	// Should fall back to mock mode when SPIRE is not available
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := client.ConnectWithFallback(ctx)
	if err != nil {
		t.Errorf("ConnectWithFallback should not return error in mock mode: %v", err)
	}

	if !client.initialized {
		t.Error("Client should be initialized after ConnectWithFallback")
	}
}

func TestGetIdentityMockMode(t *testing.T) {
	client := NewClient("")
	client.initialized = true // Simulate initialized but no source (mock mode)

	identity, err := client.GetIdentity()
	if err != nil {
		t.Fatalf("GetIdentity failed: %v", err)
	}

	if identity == nil {
		t.Fatal("GetIdentity returned nil identity")
	}

	if identity.TrustDomain != "mock.local" {
		t.Errorf("Expected mock trust domain, got %s", identity.TrustDomain)
	}

	if identity.WorkloadID != "mock-agent" {
		t.Errorf("Expected mock workload ID, got %s", identity.WorkloadID)
	}

	if identity.Attested {
		t.Error("Mock identity should not be attested")
	}
}

func TestBindUserToAgent(t *testing.T) {
	client := NewClient("")

	permissions := []string{"read", "write"}
	err := client.BindUserToAgent("user123", "agent456", permissions, 1*time.Hour)
	if err != nil {
		t.Fatalf("BindUserToAgent failed: %v", err)
	}

	// Verify binding was created
	binding, ok := client.GetBinding("agent456")
	if !ok {
		t.Fatal("Binding not found after creation")
	}

	if binding.UserID != "user123" {
		t.Errorf("Expected user ID user123, got %s", binding.UserID)
	}

	if binding.AgentID != "agent456" {
		t.Errorf("Expected agent ID agent456, got %s", binding.AgentID)
	}

	if len(binding.Permissions) != 2 {
		t.Errorf("Expected 2 permissions, got %d", len(binding.Permissions))
	}

	if binding.Attestation != "direct_binding" {
		t.Errorf("Expected attestation direct_binding, got %s", binding.Attestation)
	}
}

func TestGetBindingExpired(t *testing.T) {
	client := NewClient("")

	// Create a binding that's already expired
	client.bindings["expired-agent"] = &UserBinding{
		UserID:    "user123",
		AgentID:   "expired-agent",
		CreatedAt: time.Now().Add(-2 * time.Hour),
		ExpiresAt: time.Now().Add(-1 * time.Hour), // Expired 1 hour ago
	}

	binding, ok := client.GetBinding("expired-agent")
	if ok {
		t.Error("GetBinding should return false for expired binding")
	}
	if binding != nil {
		t.Error("GetBinding should return nil for expired binding")
	}
}

func TestRevokeBinding(t *testing.T) {
	client := NewClient("")

	// Create a binding
	_ = client.BindUserToAgent("user123", "agent456", []string{"read"}, 1*time.Hour)

	// Revoke it
	client.RevokeBinding("agent456")

	// Verify it's gone
	_, ok := client.GetBinding("agent456")
	if ok {
		t.Error("Binding should not exist after revocation")
	}
}

func TestCleanupExpiredBindings(t *testing.T) {
	client := NewClient("")

	// Create expired binding
	client.bindings["expired1"] = &UserBinding{
		AgentID:   "expired1",
		ExpiresAt: time.Now().Add(-1 * time.Hour),
	}
	client.bindings["expired2"] = &UserBinding{
		AgentID:   "expired2",
		ExpiresAt: time.Now().Add(-30 * time.Minute),
	}

	// Create valid binding
	client.bindings["valid"] = &UserBinding{
		AgentID:   "valid",
		ExpiresAt: time.Now().Add(1 * time.Hour),
	}

	count := client.CleanupExpiredBindings()

	if count != 2 {
		t.Errorf("Expected 2 bindings cleaned up, got %d", count)
	}

	if len(client.bindings) != 1 {
		t.Errorf("Expected 1 binding remaining, got %d", len(client.bindings))
	}

	if _, ok := client.bindings["valid"]; !ok {
		t.Error("Valid binding was incorrectly removed")
	}
}

func TestExtractWorkloadID(t *testing.T) {
	tests := []struct {
		path     string
		expected string
	}{
		{"/ns/default/sa/my-agent", "my-agent"},
		{"/workload/agent123", "agent123"},
		{"/custom/path/to/workload", "workload"},
		{"/simple", "simple"},
		{"", ""},
	}

	for _, tt := range tests {
		result := extractWorkloadID(tt.path)
		if result != tt.expected {
			t.Errorf("extractWorkloadID(%q) = %q, expected %q", tt.path, result, tt.expected)
		}
	}
}

func TestIdentityContextToMap(t *testing.T) {
	ic := &IdentityContext{
		AgentIdentity: &AgentIdentity{
			SPIFFEID:    "spiffe://example.com/agent/test",
			TrustDomain: "example.com",
			WorkloadID:  "test-agent",
			Attested:    true,
		},
		UserBinding: &UserBinding{
			UserID:      "user123",
			Permissions: []string{"read", "write"},
			ExpiresAt:   time.Now().Add(1 * time.Hour),
		},
		RequestTime: time.Now(),
	}

	m := ic.ToMap()

	if _, ok := m["request_time"]; !ok {
		t.Error("Missing request_time in map")
	}

	agent, ok := m["agent"].(map[string]interface{})
	if !ok {
		t.Fatal("Missing or invalid agent in map")
	}

	if agent["spiffe_id"] != "spiffe://example.com/agent/test" {
		t.Errorf("Wrong spiffe_id in map: %v", agent["spiffe_id"])
	}

	user, ok := m["user"].(map[string]interface{})
	if !ok {
		t.Fatal("Missing or invalid user in map")
	}

	if user["user_id"] != "user123" {
		t.Errorf("Wrong user_id in map: %v", user["user_id"])
	}
}

func TestClose(t *testing.T) {
	client := NewClient("")
	client.initialized = true

	err := client.Close()
	if err != nil {
		t.Errorf("Close should not return error: %v", err)
	}

	// Double close should not panic
	err = client.Close()
	if err != nil {
		t.Errorf("Double close should not return error: %v", err)
	}
}

func TestValidateIdentity(t *testing.T) {
	client := NewClient("")
	client.initialized = true

	// Create a binding for the agent
	_ = client.BindUserToAgent("user123", "test-agent", []string{"read"}, 1*time.Hour)

	ctx := context.Background()
	identity, err := client.ValidateIdentity(ctx, "spiffe://mock.local/workload/test-agent")
	if err != nil {
		t.Fatalf("ValidateIdentity failed: %v", err)
	}

	if identity.SPIFFEID != "spiffe://mock.local/workload/test-agent" {
		t.Errorf("Wrong SPIFFE ID: %s", identity.SPIFFEID)
	}

	if identity.WorkloadID != "test-agent" {
		t.Errorf("Wrong workload ID: %s", identity.WorkloadID)
	}

	// Should have the user binding
	if identity.UserID != "user123" {
		t.Errorf("Expected user ID user123, got %s", identity.UserID)
	}
}

func TestValidateIdentityInvalidSPIFFEID(t *testing.T) {
	client := NewClient("")
	client.initialized = true

	ctx := context.Background()
	_, err := client.ValidateIdentity(ctx, "not-a-valid-spiffe-id")
	if err == nil {
		t.Error("ValidateIdentity should fail for invalid SPIFFE ID")
	}
}

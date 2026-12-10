package policy

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arunsanna/agentmesh/pkg/parser"
)

func TestNewEngine(t *testing.T) {
	// Create a temp directory with test policies
	tmpDir, err := os.MkdirTemp("", "policy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// Write a simple policy
	policy := `
package agentmesh.authz
import rego.v1
default authz := {"allow": true, "reason": "allowed"}
`
	err = os.WriteFile(filepath.Join(tmpDir, "test.rego"), []byte(policy), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	engine, err := NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	if engine.policyDir != tmpDir {
		t.Errorf("Expected policyDir %s, got %s", tmpDir, engine.policyDir)
	}

	if len(engine.policies) == 0 {
		t.Error("No policies loaded")
	}
}

func TestNewEngineDefaultPolicy(t *testing.T) {
	// Use a non-existent directory
	engine, err := NewEngine("/non/existent/path")
	if err != nil {
		t.Fatalf("NewEngine should not fail with default policy: %v", err)
	}

	if len(engine.policies) == 0 {
		t.Error("Should have loaded default policy")
	}
}

func TestEvaluateAllows(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "policy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// Write a policy that allows all with proper structure
	// Using conditional rule with `if true` for Rego v1 compatibility
	policy := `package agentmesh.authz

import rego.v1

authz := {"allow": true, "reason": "allowed by test policy"} if {
	true
}
`
	err = os.WriteFile(filepath.Join(tmpDir, "allow.rego"), []byte(policy), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	engine, err := NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	p := parser.NewMCPParser()
	msg, err := p.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/user/doc.txt"}}}`))
	if err != nil {
		t.Fatalf("Failed to parse message: %v", err)
	}

	decision, err := engine.Evaluate(context.Background(), msg)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	if !decision.Allow {
		t.Errorf("Expected allow=true, got allow=false, reason=%s", decision.Reason)
	}
}

func TestEvaluateDenies(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "policy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// Write a policy that denies all
	policy := `package agentmesh.authz

import rego.v1

authz := {"allow": false, "reason": "denied by policy"} if {
	true
}
`
	err = os.WriteFile(filepath.Join(tmpDir, "deny.rego"), []byte(policy), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	engine, err := NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	p := parser.NewMCPParser()
	msg, err := p.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/passwd"}}}`))
	if err != nil {
		t.Fatalf("Failed to parse message: %v", err)
	}

	decision, err := engine.Evaluate(context.Background(), msg)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	if decision.Allow {
		t.Error("Expected allow=false, got allow=true")
	}
}

func TestReload(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "policy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// Write initial policy
	policy1 := `
package agentmesh.authz
import rego.v1
default authz := {"allow": true, "reason": "v1"}
`
	err = os.WriteFile(filepath.Join(tmpDir, "test.rego"), []byte(policy1), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	engine, err := NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Update policy
	policy2 := `
package agentmesh.authz
import rego.v1
default authz := {"allow": false, "reason": "v2"}
`
	err = os.WriteFile(filepath.Join(tmpDir, "test.rego"), []byte(policy2), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	// Reload
	err = engine.Reload("")
	if err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	// Verify reloadCount increased
	stats := engine.Stats()
	if stats["reload_count"].(int) != 1 {
		t.Errorf("Expected reload_count=1, got %v", stats["reload_count"])
	}
}

func TestOnReload(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "policy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	policy := `
package agentmesh.authz
import rego.v1
default authz := {"allow": true, "reason": "allowed"}
`
	err = os.WriteFile(filepath.Join(tmpDir, "test.rego"), []byte(policy), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	engine, err := NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Register callback
	callbackCalled := false
	engine.OnReload(func(success bool, err error) {
		callbackCalled = true
		if !success {
			t.Error("Expected success=true in callback")
		}
	})

	// Trigger reload
	_ = engine.Reload("")

	if !callbackCalled {
		t.Error("Reload callback was not called")
	}
}

func TestStats(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "policy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	policy := `
package agentmesh.authz
import rego.v1
default authz := {"allow": true, "reason": "allowed"}
`
	err = os.WriteFile(filepath.Join(tmpDir, "test.rego"), []byte(policy), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	engine, err := NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	stats := engine.Stats()

	if stats["policy_dir"].(string) != tmpDir {
		t.Errorf("Expected policy_dir=%s, got %v", tmpDir, stats["policy_dir"])
	}

	if stats["policy_count"].(int) != 1 {
		t.Errorf("Expected policy_count=1, got %v", stats["policy_count"])
	}

	if stats["reload_count"].(int) != 0 {
		t.Errorf("Expected reload_count=0, got %v", stats["reload_count"])
	}

	if _, ok := stats["last_reload"].(time.Time); !ok {
		t.Error("Expected last_reload to be a time.Time")
	}
}

func TestStartWatching(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "policy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	policy := `
package agentmesh.authz
import rego.v1
default authz := {"allow": true, "reason": "allowed"}
`
	err = os.WriteFile(filepath.Join(tmpDir, "test.rego"), []byte(policy), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	engine, err := NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	err = engine.StartWatching()
	if err != nil {
		t.Fatalf("StartWatching failed: %v", err)
	}

	// Verify watching is true
	stats := engine.Stats()
	if stats["watching"].(bool) != true {
		t.Error("Expected watching=true after StartWatching")
	}

	// Stop watching
	engine.StopWatching()
}

func TestStopWatching(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "policy-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	policy := `
package agentmesh.authz
import rego.v1
default authz := {"allow": true, "reason": "allowed"}
`
	err = os.WriteFile(filepath.Join(tmpDir, "test.rego"), []byte(policy), 0644)
	if err != nil {
		t.Fatalf("Failed to write policy: %v", err)
	}

	engine, err := NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	_ = engine.StartWatching()
	engine.StopWatching()

	// Should not panic on double stop
	engine.StopWatching()
}

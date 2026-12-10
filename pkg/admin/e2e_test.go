package admin

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/arunsanna/agentmesh/pkg/policy"
	"github.com/arunsanna/agentmesh/pkg/registry"
)

const e2eAgent = "spiffe://agentmesh.io/agent/e2e"

func decide(t *testing.T, e *policy.Engine, tool string) bool {
	t.Helper()
	d, err := e.EvaluateRaw(context.Background(), map[string]interface{}{
		"method":   "tools/call",
		"tool":     map[string]interface{}{"name": tool, "arguments": map[string]interface{}{}},
		"identity": map[string]interface{}{"spiffe_id": e2eAgent, "trust_domain": "agentmesh.io", "attested": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return d.Allow
}

// TestRuleChangeAppliesToNextRequest drives the real engine and the real
// policy files through the admin API: a denied call becomes allowed after an
// edit, and an allowed call becomes denied after another, with no restart.
func TestRuleChangeAppliesToNextRequest(t *testing.T) {
	regPath := filepath.Join(t.TempDir(), "reg.json")
	if err := registry.Save(regPath, registry.Default()); err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(regPath)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(filepath.Join("..", "..", "policies", "rego"))
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.SetRegistry(reg); err != nil {
		t.Fatal(err)
	}
	store := registry.NewStore(regPath, reg, engine)
	srv := newServerFor(t, store, engine)

	// Unregistered agent falls under the default rule: git__status is not blocked
	// there, but execute_command is.
	if decide(t, engine, "execute_command") {
		t.Fatal("execute_command should be denied for an unregistered agent")
	}

	// Register the agent with an allowlist that excludes git__status: denied.
	if code, _ := do(t, srv, "POST", "/api/agents", testToken, `{"id":"`+e2eAgent+`","allowed_tools":["git__log"]}`); code != 201 {
		t.Fatalf("create: %d", code)
	}
	if decide(t, engine, "git__status") {
		t.Fatal("git__status should be denied before the edit")
	}
	if !decide(t, engine, "git__log") {
		t.Fatal("git__log should be allowed")
	}

	// Edit through the API: allow git__status. Same call is now allowed.
	if code, _ := do(t, srv, "PUT", "/api/agents?id="+e2eAgent, testToken, `{"allowed_tools":["git__log","git__status"]}`); code != 200 {
		t.Fatalf("update: %d", code)
	}
	if !decide(t, engine, "git__status") {
		t.Fatal("git__status should be allowed after the edit")
	}

	// And the reverse: block it. Same call is denied again.
	if code, _ := do(t, srv, "PUT", "/api/agents?id="+e2eAgent, testToken, `{"allowed_tools":["git__log","git__status"],"blocked_tools":["git__status"]}`); code != 200 {
		t.Fatalf("update: %d", code)
	}
	if decide(t, engine, "git__status") {
		t.Fatal("git__status should be denied after it was blocked")
	}

	// Deleting the agent returns it to the default rule.
	if code, _ := do(t, srv, "DELETE", "/api/agents?id="+e2eAgent, testToken, ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if !decide(t, engine, "git__status") {
		t.Fatal("after delete the default rule (no allowlist, git__status not blocked) should allow git__status")
	}

	// The file on disk matches what is in force.
	if onDisk, err := registry.Load(regPath); err != nil || len(onDisk.Agents) != 4 {
		t.Fatalf("file state: %v", err)
	}
}

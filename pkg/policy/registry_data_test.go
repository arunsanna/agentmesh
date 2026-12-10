package policy

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/arunsanna/agentmesh/pkg/registry"
)

const trader = "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading"

func realEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewEngine(filepath.Join("..", "..", "policies", "rego"))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func call(t *testing.T, e *Engine, id, tool string) *Decision {
	t.Helper()
	d, err := e.EvaluateRaw(context.Background(), map[string]interface{}{
		"method":   "tools/call",
		"tool":     map[string]interface{}{"name": tool, "arguments": map[string]interface{}{}},
		"identity": map[string]interface{}{"spiffe_id": id, "trust_domain": "agentmesh.io", "attested": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBuiltInRegistryDecides(t *testing.T) {
	e := realEngine(t)
	if d := call(t, e, trader, "get_stock_price"); !d.Allow {
		t.Fatalf("allowed tool denied: %s", d.Reason)
	}
	if d := call(t, e, trader, "send_email"); d.Allow {
		t.Fatal("blocked tool allowed")
	}
}

func TestSetRegistryAppliesAndSurvivesReload(t *testing.T) {
	e := realEngine(t)
	r := registry.Default()
	rule := r.Agents[trader]
	rule.AllowedTools = append(rule.AllowedTools, "git__status")
	r.Agents[trader] = rule
	if d := call(t, e, trader, "git__status"); d.Allow {
		t.Fatal("git__status should be outside the allowlist before the change")
	}
	if err := e.SetRegistry(r); err != nil {
		t.Fatal(err)
	}
	if d := call(t, e, trader, "git__status"); !d.Allow {
		t.Fatalf("new rule not applied: %s", d.Reason)
	}
	if err := e.Reload(""); err != nil {
		t.Fatal(err)
	}
	if d := call(t, e, trader, "git__status"); !d.Allow {
		t.Fatal("a policy reload dropped the registry data")
	}
}

func TestSetRegistryInvalidKeepsPrevious(t *testing.T) {
	e := realEngine(t)
	bad := registry.Default()
	bad.TrustedDomain = "nonsense"
	if err := e.SetRegistry(bad); err == nil {
		t.Fatal("want error")
	}
	if d := call(t, e, trader, "get_stock_price"); !d.Allow {
		t.Fatal("previous registry no longer in force")
	}
}

func TestPolicyFiles(t *testing.T) {
	files := realEngine(t).PolicyFiles()
	if len(files) < 10 {
		t.Fatalf("expected the shipped policy files, got %d", len(files))
	}
}

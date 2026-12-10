package admin

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arunsanna/agentmesh/pkg/policy"
	"github.com/arunsanna/agentmesh/pkg/registry"
)

const researchAgent = "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-research"

// newEvalServer wires the real engine and the real policy files behind the
// admin handler, with the built-in registry.
func newEvalServer(t *testing.T) (*httptest.Server, *registry.Registry) {
	t.Helper()
	reg := registry.Default()
	engine, err := policy.NewEngine(filepath.Join("..", "..", "policies", "rego"))
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.SetRegistry(reg); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "reg.json")
	if err := registry.Save(path, reg); err != nil {
		t.Fatal(err)
	}
	store := registry.NewStore(path, reg, engine)
	srv := httptest.NewServer(Handler(testToken, store, engine, WithEvaluator(engine)))
	t.Cleanup(srv.Close)
	return srv, reg
}

func evalBody(agent, tool, args string) string {
	return `{"agent_id":"` + agent + `","tool":"` + tool + `","arguments":` + args + `}`
}

func TestEvaluateRequiresToken(t *testing.T) {
	srv, _ := newEvalServer(t)
	body := evalBody(researchAgent, "web_search", "{}")
	for _, tok := range []string{"", "wrong-token-value-xxxx"} {
		if code, _ := do(t, srv, "POST", "/api/evaluate", tok, body); code != http.StatusUnauthorized {
			t.Errorf("token=%q: status %d, want 401", tok, code)
		}
	}
}

func TestEvaluateAllowedVerdict(t *testing.T) {
	srv, _ := newEvalServer(t)
	code, out := do(t, srv, "POST", "/api/evaluate", testToken, evalBody(researchAgent, "web_search", `{"q":"x"}`))
	if code != 200 || out["allow"] != true {
		t.Fatalf("want allow: %d %v", code, out)
	}
}

func TestEvaluateDeniedVerdictHasReason(t *testing.T) {
	srv, _ := newEvalServer(t)
	cases := []struct{ name, agent, tool string }{
		{"blocked tool", researchAgent, "execute_command"},
		{"outside trusted domain", "spiffe://other.example/agent/x", "web_search"},
	}
	for _, c := range cases {
		code, out := do(t, srv, "POST", "/api/evaluate", testToken, evalBody(c.agent, c.tool, "{}"))
		reason, _ := out["reason"].(string)
		if code != 200 || out["allow"] != false || reason == "" {
			t.Errorf("%s: want deny with a reason: %d %v", c.name, code, out)
		}
	}
}

func TestEvaluateChangesNoState(t *testing.T) {
	srv, reg := newEvalServer(t)
	before := len(reg.Agents)
	do(t, srv, "POST", "/api/evaluate", testToken, evalBody("spiffe://agentmesh.io/agent/never-registered", "web_search", "{}"))
	code, out := do(t, srv, "GET", "/api/agents", testToken, "")
	if code != 200 || len(out["agents"].([]interface{})) != before {
		t.Fatalf("evaluate changed the registry: %d %v", code, out)
	}
}

func TestEvaluateValidation(t *testing.T) {
	srv, _ := newEvalServer(t)
	cases := []struct {
		name, body string
		want       int
	}{
		{"not json", "nope", 400},
		{"empty body", "", 400},
		{"missing agent", `{"tool":"x"}`, 400},
		{"not spiffe", evalBody("http://example.com/a", "x", "{}"), 400},
		{"bad spiffe path", evalBody("spiffe://agentmesh.io/", "x", "{}"), 400},
		{"empty tool", evalBody(researchAgent, "", "{}"), 400},
		{"blank tool", evalBody(researchAgent, "   ", "{}"), 400},
		{"control char in tool", `{"agent_id":"` + researchAgent + `","tool":"a\u0000b"}`, 400},
		{"long tool", evalBody(researchAgent, strings.Repeat("a", 300), "{}"), 400},
		{"arguments not an object", evalBody(researchAgent, "x", `[1]`), 400},
		{"unknown field", `{"agent_id":"` + researchAgent + `","tool":"x","admin":true}`, 400},
		{"body too large", evalBody(researchAgent, "x", `{"a":"`+strings.Repeat("b", 70<<10)+`"}`), 413},
	}
	for _, c := range cases {
		if code, _ := do(t, srv, "POST", "/api/evaluate", testToken, c.body); code != c.want {
			t.Errorf("%s: status %d, want %d", c.name, code, c.want)
		}
	}
}

func TestEvaluateWithoutEngineIsNotImplemented(t *testing.T) {
	srv, _ := newTestServer(t)
	if code, _ := do(t, srv, "POST", "/api/evaluate", testToken, evalBody(researchAgent, "x", "{}")); code != http.StatusNotImplemented {
		t.Fatalf("status %d, want 501", code)
	}
}

func TestInfoReportsVersion(t *testing.T) {
	srv, _ := newTestServer(t)
	code, out := do(t, srv, "GET", "/api/info", testToken, "")
	if code != 200 || out["version"] != Version {
		t.Fatalf("info: %d %v", code, out)
	}
}

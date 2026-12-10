package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arunsanna/agentmesh/pkg/registry"
)

const (
	testToken = "REPLACE_ME-test-token-0001"
	newID     = "spiffe://agentmesh.io/agent/new-one"
)

type okApplier struct{}

func (okApplier) SetRegistry(*registry.Registry) error { return nil }

type fakeFiles struct{}

func (fakeFiles) PolicyFiles() []string { return []string{"a.rego", "b.rego"} }

func newTestServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "reg.json")
	if err := registry.Save(path, registry.Default()); err != nil {
		t.Fatal(err)
	}
	store := registry.NewStore(path, registry.Default(), okApplier{})
	srv := httptest.NewServer(Handler(testToken, store, fakeFiles{}))
	t.Cleanup(srv.Close)
	return srv, path
}

func newServerFor(t *testing.T, store Store, files PolicyFiles) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(Handler(testToken, store, files))
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, srv *httptest.Server, method, path, token, body string) (int, map[string]interface{}) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out map[string]interface{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestEveryAPIRouteRequiresToken(t *testing.T) {
	srv, _ := newTestServer(t)
	routes := []struct{ method, path string }{
		{"GET", "/api/agents"}, {"GET", "/api/agents?id=" + newID}, {"POST", "/api/agents"},
		{"PUT", "/api/agents?id=" + newID}, {"DELETE", "/api/agents?id=" + newID},
		{"GET", "/api/default-policy"}, {"PUT", "/api/default-policy"},
		{"GET", "/api/policy-files"}, {"POST", "/api/evaluate"}, {"GET", "/api/info"}, {"GET", "/api/unknown"}, {"POST", "/api/policy-files"},
	}
	for _, r := range routes {
		for _, tok := range []string{"", "wrong-token-value-xxxx"} {
			if code, _ := do(t, srv, r.method, r.path, tok, "{}"); code != http.StatusUnauthorized {
				t.Errorf("%s %s token=%q: status %d, want 401", r.method, r.path, tok, code)
			}
		}
	}
	// Other schemes and a bare token are refused as well.
	req, _ := http.NewRequest("GET", srv.URL+"/api/agents", nil)
	req.Header.Set("Authorization", testToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bare token accepted: %d", res.StatusCode)
	}
}

func TestStaticShellHasNoData(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, p := range []string{"/"} {
		res, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != 200 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
		if !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s: missing CSP", p)
		}
	}
	for _, p := range []string{"/registry.json", "/app.js", "/fallback.html", "/static/fallback.html"} {
		if res, _ := http.Get(srv.URL + p); res.StatusCode != 404 {
			t.Errorf("unexpected static path %s served: %d", p, res.StatusCode)
		}
	}
}

func TestAgentCRUD(t *testing.T) {
	srv, path := newTestServer(t)
	code, out := do(t, srv, "GET", "/api/agents", testToken, "")
	if code != 200 || len(out["agents"].([]interface{})) != 4 || out["trusted_domain"] != "spiffe://agentmesh.io/" {
		t.Fatalf("list: %d %v", code, out)
	}
	code, out = do(t, srv, "POST", "/api/agents", testToken, `{"id":"`+newID+`","allowed_tools":["git__status"],"max_trade_value":5}`)
	if code != 201 || out["id"] != newID {
		t.Fatalf("create: %d %v", code, out)
	}
	if code, _ = do(t, srv, "POST", "/api/agents", testToken, `{"id":"`+newID+`"}`); code != 409 {
		t.Fatalf("duplicate create: %d", code)
	}
	code, out = do(t, srv, "GET", "/api/agents?id="+newID, testToken, "")
	if code != 200 || out["max_trade_value"] != float64(5) || out["blocked_tools"] == nil {
		t.Fatalf("get: %d %v", code, out)
	}
	code, out = do(t, srv, "PUT", "/api/agents?id="+newID, testToken, `{"allowed_tools":[],"blocked_tools":["x"],"read_only":true}`)
	if code != 200 || out["read_only"] != true {
		t.Fatalf("update: %d %v", code, out)
	}
	if reg, err := registry.Load(path); err != nil || !reg.Agents[newID].ReadOnly {
		t.Fatalf("file not updated: %v", err)
	}
	if code, _ = do(t, srv, "DELETE", "/api/agents?id="+newID, testToken, ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	for _, m := range []string{"GET", "DELETE"} {
		if code, _ = do(t, srv, m, "/api/agents?id="+newID, testToken, ""); code != 404 {
			t.Fatalf("%s missing: %d", m, code)
		}
	}
	if code, _ = do(t, srv, "PUT", "/api/agents?id="+newID, testToken, `{}`); code != 404 {
		t.Fatalf("update missing: %d", code)
	}
}

func TestDefaultPolicyAndFiles(t *testing.T) {
	srv, _ := newTestServer(t)
	code, out := do(t, srv, "GET", "/api/default-policy", testToken, "")
	if code != 200 || len(out["blocked_tools"].([]interface{})) != 4 {
		t.Fatalf("get default: %d %v", code, out)
	}
	code, out = do(t, srv, "PUT", "/api/default-policy", testToken, `{"allowed_tools":["git__status"],"blocked_tools":[]}`)
	if code != 200 || len(out["allowed_tools"].([]interface{})) != 1 {
		t.Fatalf("set default: %d %v", code, out)
	}
	code, out = do(t, srv, "GET", "/api/policy-files", testToken, "")
	if code != 200 || len(out["files"].([]interface{})) != 2 {
		t.Fatalf("files: %d %v", code, out)
	}
}

func TestValidationFailuresChangeNothing(t *testing.T) {
	srv, path := newTestServer(t)
	before, _ := os.ReadFile(path)
	cases := []struct{ name, method, path, body string }{
		{"bad id", "POST", "/api/agents", `{"id":"not-spiffe"}`},
		{"outside domain", "POST", "/api/agents", `{"id":"spiffe://other.io/x"}`},
		{"empty id", "POST", "/api/agents", `{}`},
		{"empty tool", "POST", "/api/agents", `{"id":"` + newID + `","allowed_tools":[""]}`},
		{"negative limit", "POST", "/api/agents", `{"id":"` + newID + `","max_recipients":-2}`},
		{"string limit", "POST", "/api/agents", `{"id":"` + newID + `","max_trade_value":"1"}`},
		{"unknown field", "POST", "/api/agents", `{"id":"` + newID + `","admin":true}`},
		{"not json", "POST", "/api/agents", `nope`},
		{"update bad tool", "PUT", "/api/agents?id=spiffe://agentmesh.io/agent/test-agent", `{"blocked_tools":["  "]}`},
		{"update no id", "PUT", "/api/agents", `{}`},
		{"delete no id", "DELETE", "/api/agents", ""},
		{"default negative", "PUT", "/api/default-policy", `{"max_trade_value":-1}`},
	}
	for _, c := range cases {
		code, out := do(t, srv, c.method, c.path, testToken, c.body)
		if code < 400 || code >= 500 || out["error"] == nil || out["error"] == "" {
			t.Errorf("%s: status %d body %v", c.name, code, out)
		}
	}
	if code, _ := do(t, srv, "POST", "/api/agents", testToken, `{"id":"`+newID+`","pad":"`+strings.Repeat("x", maxBody)+`"}`); code != 413 {
		t.Errorf("oversized body: %d", code)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("registry file changed by rejected requests")
	}
}

func TestLoadToken(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "tok")
	if err := os.WriteFile(good, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	none := func(string) string { return "" }
	if tok, err := LoadToken(good, none); err != nil || tok != testToken {
		t.Fatalf("file: %q %v", tok, err)
	}
	env := func(k string) string {
		if k == TokenEnv {
			return testToken
		}
		return ""
	}
	if tok, err := LoadToken("", env); err != nil || tok != testToken {
		t.Fatalf("env: %q %v", tok, err)
	}
	if _, err := LoadToken("", none); err == nil {
		t.Fatal("no token configured must be an error")
	}
	short := filepath.Join(dir, "short")
	_ = os.WriteFile(short, []byte("abc"), 0o600)
	if _, err := LoadToken(short, none); err == nil {
		t.Fatal("short token must be refused")
	}
	if _, err := LoadToken(filepath.Join(dir, "missing"), none); err == nil {
		t.Fatal("missing file must be an error")
	}
}

func TestNormalizeAddr(t *testing.T) {
	cases := map[string]string{":9443": "127.0.0.1:9443", "9443": "127.0.0.1:9443", "0.0.0.0:9443": "0.0.0.0:9443", "localhost:1": "localhost:1"}
	for in, want := range cases {
		if got, err := NormalizeAddr(in); err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "a:b:c"} {
		if _, err := NormalizeAddr(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

package registry

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleID = "spiffe://agentmesh.io/agent/unit"

func TestDefaultMatchesShippedFiles(t *testing.T) {
	def, _ := json.Marshal(Default())
	ex, err := Load(filepath.Join("..", "..", "examples", "agent-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	exb, _ := json.Marshal(ex)
	if string(def) != string(exb) {
		t.Fatal("examples/agent-registry.json differs from the built-in default")
	}
	// The data file used by opa test must hold the same registry.
	raw, err := os.ReadFile(filepath.Join("..", "..", "policies", "rego", "registry_test_data.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wrapped map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		t.Fatal(err)
	}
	r, err := Parse(wrapped[DataKey])
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := json.Marshal(r)
	if string(rb) != string(def) {
		t.Fatal("policies/rego/registry_test_data.json differs from the built-in default")
	}
	if len(Default().Agents) != 4 {
		t.Fatalf("want 4 sample agents, got %d", len(Default().Agents))
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"not json":       `{`,
		"unknown field":  `{"trusted_domain":"spiffe://a.io/","default_agent_policy":{},"agents":{},"x":1}`,
		"bad domain":     `{"trusted_domain":"a.io","default_agent_policy":{},"agents":{}}`,
		"bad id":         `{"trusted_domain":"spiffe://a.io/","default_agent_policy":{},"agents":{"http://a.io/x":{}}}`,
		"outside domain": `{"trusted_domain":"spiffe://a.io/","default_agent_policy":{},"agents":{"spiffe://b.io/x":{}}}`,
		"empty tool":     `{"trusted_domain":"spiffe://a.io/","default_agent_policy":{"allowed_tools":[" "]},"agents":{}}`,
		"negative limit": `{"trusted_domain":"spiffe://a.io/","default_agent_policy":{},"agents":{"spiffe://a.io/x":{"max_trade_value":-1}}}`,
		"trailing data":  `{"trusted_domain":"spiffe://a.io/","default_agent_policy":{},"agents":{}} {}`,
		"string limit":   `{"trusted_domain":"spiffe://a.io/","default_agent_policy":{},"agents":{"spiffe://a.io/x":{"max_recipients":"ten"}}}`,
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestValidateAgentID(t *testing.T) {
	ok := []string{"spiffe://a.io/x", "spiffe://a.io/ns/n/sa/s"}
	bad := []string{"", "spiffe://a.io", "spiffe://a.io/", "spiffe://a.io/x/", "spiffe://a.io//x", "spiffe://a.io/../x", "spiffe://a.io/x y", "spiffe://a.io:80/x", "spiffe://a.io/x?q=1", "spiffe://a.io/x#f", "spiffe://u@a.io/x", "https://a.io/x", "spiffe:///x"}
	for _, id := range ok {
		if err := ValidateAgentID(id, "spiffe://a.io/"); err != nil {
			t.Errorf("%q: %v", id, err)
		}
	}
	for _, id := range bad {
		if err := ValidateAgentID(id, "spiffe://a.io/"); err == nil {
			t.Errorf("%q: want error", id)
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("want error")
	}
}

func TestSaveAtomicRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "reg.json")
	r := Default()
	max := 5.0
	r.Agents[sampleID] = Rule{AllowedTools: []string{"a"}, MaxRecipients: &max}
	if err := Save(path, r); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := back.Agents[sampleID]
	if len(got.AllowedTools) != 1 || got.MaxRecipients == nil || *got.MaxRecipients != 5 {
		t.Fatalf("round trip lost data: %+v", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp file left behind: %v", entries)
	}
}

func TestSaveInvalidKeepsOldFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reg.json")
	if err := Save(path, Default()); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	bad := Default()
	bad.Agents["nonsense"] = Rule{}
	if err := Save(path, bad); err == nil {
		t.Fatal("want error")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("file changed by a failed save")
	}
}

func TestSaveFailsInMissingDir(t *testing.T) {
	if err := Save(filepath.Join(t.TempDir(), "no", "reg.json"), Default()); err == nil {
		t.Fatal("want error")
	}
}

type fakeApplier struct {
	err  error
	last *Registry
}

func (f *fakeApplier) SetRegistry(r *Registry) error {
	if f.err != nil {
		return f.err
	}
	f.last = r
	return nil
}

func newStore(t *testing.T, ap Applier) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "reg.json")
	if err := Save(path, Default()); err != nil {
		t.Fatal(err)
	}
	return NewStore(path, Default(), ap), path
}

func TestStoreOperations(t *testing.T) {
	ap := &fakeApplier{}
	s, path := newStore(t, ap)
	if err := s.Create(sampleID, Rule{AllowedTools: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.Create(sampleID, Rule{}), ErrExists) {
		t.Fatal("want ErrExists")
	}
	if err := s.Update(sampleID, Rule{BlockedTools: []string{"y"}}); err != nil {
		t.Fatal(err)
	}
	r, _ := s.Get(sampleID)
	if len(r.BlockedTools) != 1 || len(r.AllowedTools) != 0 {
		t.Fatalf("update not applied: %+v", r)
	}
	if err := s.SetDefault(Rule{BlockedTools: []string{"z"}}); err != nil {
		t.Fatal(err)
	}
	if ap.last.DefaultAgentPolicy.BlockedTools[0] != "z" {
		t.Fatal("applier did not get the new default")
	}
	onDisk, _ := Load(path)
	if _, ok := onDisk.Agents[sampleID]; !ok {
		t.Fatal("change not written to file")
	}
	if err := s.Delete(sampleID); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.Delete(sampleID), ErrNotFound) || !errors.Is(s.Update(sampleID, Rule{}), ErrNotFound) {
		t.Fatal("want ErrNotFound")
	}
	if _, err := s.Get(sampleID); !errors.Is(err, ErrNotFound) {
		t.Fatal("want ErrNotFound")
	}
	if len(s.AgentIDs()) != 4 {
		t.Fatalf("ids: %v", s.AgentIDs())
	}
}

func TestStoreValidationFailureChangesNothing(t *testing.T) {
	ap := &fakeApplier{}
	s, path := newStore(t, ap)
	before, _ := os.ReadFile(path)
	err := s.Create("nonsense", Rule{})
	if !IsValidation(err) {
		t.Fatalf("want validation error, got %v", err)
	}
	neg := -1.0
	err = s.Update("spiffe://agentmesh.io/agent/test-agent", Rule{MaxTradeValue: &neg})
	if !IsValidation(err) {
		t.Fatalf("want validation error, got %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || ap.last != nil {
		t.Fatal("a rejected change altered state")
	}
}

func TestStoreApplyFailureRestoresPrevious(t *testing.T) {
	ap := &fakeApplier{err: errors.New("compile failed")}
	s, path := newStore(t, ap)
	before, _ := os.ReadFile(path)
	err := s.Create(sampleID, Rule{})
	if err == nil || IsValidation(err) || !strings.Contains(err.Error(), "compile failed") {
		t.Fatalf("want apply error, got %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("previous file not restored")
	}
	if _, err := s.Get(sampleID); !errors.Is(err, ErrNotFound) {
		t.Fatal("in-memory registry changed after failed apply")
	}
}

func TestStoreSaveFailureKeepsPrevious(t *testing.T) {
	s, _ := newStore(t, &fakeApplier{})
	s.save = func(string, *Registry) error { return errors.New("disk full") }
	if err := s.Create(sampleID, Rule{}); err == nil || IsValidation(err) {
		t.Fatalf("want save error, got %v", err)
	}
	if _, err := s.Get(sampleID); !errors.Is(err, ErrNotFound) {
		t.Fatal("registry changed after failed save")
	}
}

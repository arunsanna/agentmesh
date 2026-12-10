// Package registry holds the per-agent tool rules that the policy engine
// reads as OPA data. The registry is plain JSON, validated on load and on
// every change, and saved atomically.
package registry

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DataKey is the OPA data root under which the registry is loaded
// (data.agentmesh_registry).
const DataKey = "agentmesh_registry"

//go:embed default_registry.json
var defaultJSON []byte

// Rule is the policy for one agent, or the default for unknown agents.
type Rule struct {
	AllowedTools  []string `json:"allowed_tools"`
	BlockedTools  []string `json:"blocked_tools"`
	MaxTradeValue *float64 `json:"max_trade_value,omitempty"`
	MaxRecipients *float64 `json:"max_recipients,omitempty"`
	ReadOnly      bool     `json:"read_only,omitempty"`
	TestMode      bool     `json:"test_mode,omitempty"`
}

// Registry is the full registry document.
type Registry struct {
	TrustedDomain      string          `json:"trusted_domain"`
	DefaultAgentPolicy Rule            `json:"default_agent_policy"`
	Agents             map[string]Rule `json:"agents"`
}

// Default returns the built-in registry, which matches the sample agents the
// policy shipped with before the registry existed.
func Default() *Registry {
	r, err := Parse(defaultJSON)
	if err != nil {
		panic("registry: built-in default is invalid: " + err.Error())
	}
	return r
}

// Parse decodes and validates a registry document. Unknown fields are rejected.
func Parse(b []byte) (*Registry, error) {
	var r Registry
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("invalid registry JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid registry JSON: trailing data")
	}
	r.normalize()
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Load reads and validates a registry file.
func Load(path string) (*Registry, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return nil, fmt.Errorf("read registry: %w", err)
	}
	r, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// normalize makes nil slices and maps empty so JSON and OPA see arrays.
func (r *Registry) normalize() {
	r.DefaultAgentPolicy.normalize()
	if r.Agents == nil {
		r.Agents = map[string]Rule{}
	}
	for id, rule := range r.Agents {
		rule.normalize()
		r.Agents[id] = rule
	}
}

func (u *Rule) normalize() {
	if u.AllowedTools == nil {
		u.AllowedTools = []string{}
	}
	if u.BlockedTools == nil {
		u.BlockedTools = []string{}
	}
}

// Clone returns a deep copy.
func (r *Registry) Clone() *Registry {
	c := &Registry{
		TrustedDomain:      r.TrustedDomain,
		DefaultAgentPolicy: r.DefaultAgentPolicy.clone(),
		Agents:             make(map[string]Rule, len(r.Agents)),
	}
	for id, rule := range r.Agents {
		c.Agents[id] = rule.clone()
	}
	return c
}

func (u Rule) clone() Rule {
	c := u
	c.AllowedTools = append([]string{}, u.AllowedTools...)
	c.BlockedTools = append([]string{}, u.BlockedTools...)
	if u.MaxTradeValue != nil {
		v := *u.MaxTradeValue
		c.MaxTradeValue = &v
	}
	if u.MaxRecipients != nil {
		v := *u.MaxRecipients
		c.MaxRecipients = &v
	}
	return c
}

// Validate checks the whole registry.
func (r *Registry) Validate() error {
	if err := ValidateTrustedDomain(r.TrustedDomain); err != nil {
		return err
	}
	if err := r.DefaultAgentPolicy.Validate(); err != nil {
		return fmt.Errorf("default_agent_policy: %w", err)
	}
	ids := make([]string, 0, len(r.Agents))
	for id := range r.Agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := ValidateAgentID(id, r.TrustedDomain); err != nil {
			return err
		}
		rule := r.Agents[id]
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("agent %s: %w", id, err)
		}
	}
	return nil
}

// ValidateTrustedDomain requires a spiffe://<trust-domain>/ prefix.
func ValidateTrustedDomain(d string) error {
	if !strings.HasPrefix(d, "spiffe://") || !strings.HasSuffix(d, "/") || len(d) <= len("spiffe:///") {
		return fmt.Errorf("trusted_domain %q must look like spiffe://<trust-domain>/", d)
	}
	host := strings.TrimSuffix(strings.TrimPrefix(d, "spiffe://"), "/")
	if strings.ContainsAny(host, "/?#@:% ") {
		return fmt.Errorf("trusted_domain %q has an invalid trust domain", d)
	}
	return nil
}

// ValidateAgentID requires a valid SPIFFE ID with a path inside the trusted domain.
func ValidateAgentID(id, trustedDomain string) error {
	if !strings.HasPrefix(id, "spiffe://") {
		return fmt.Errorf("agent id %q must be a SPIFFE ID starting with spiffe://", id)
	}
	u, err := url.Parse(id)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return fmt.Errorf("agent id %q is not a valid SPIFFE ID (spiffe://<trust-domain>/<path>)", id)
	}
	if u.Path == "" || u.Path == "/" || strings.HasSuffix(u.Path, "/") || strings.Contains(u.Path, "//") {
		return fmt.Errorf("agent id %q needs a non-empty workload path without empty segments", id)
	}
	for _, seg := range strings.Split(strings.TrimPrefix(u.Path, "/"), "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("agent id %q must not contain . or .. path segments", id)
		}
	}
	if strings.ContainsAny(id, " \t\r\n%") {
		return fmt.Errorf("agent id %q contains characters not allowed in a SPIFFE ID", id)
	}
	if trustedDomain != "" && !strings.HasPrefix(id, trustedDomain) {
		return fmt.Errorf("agent id %q is outside the trusted domain %s", id, trustedDomain)
	}
	return nil
}

// Validate checks tool names and limits of one rule.
func (u Rule) Validate() error {
	for _, list := range []struct {
		name  string
		tools []string
	}{{"allowed_tools", u.AllowedTools}, {"blocked_tools", u.BlockedTools}} {
		for i, t := range list.tools {
			if strings.TrimSpace(t) == "" {
				return fmt.Errorf("%s[%d]: tool name must be a non-empty string", list.name, i)
			}
		}
	}
	if u.MaxTradeValue != nil && !validLimit(*u.MaxTradeValue) {
		return errors.New("max_trade_value must be a non-negative number")
	}
	if u.MaxRecipients != nil && !validLimit(*u.MaxRecipients) {
		return errors.New("max_recipients must be a non-negative number")
	}
	return nil
}

func validLimit(v float64) bool { return v >= 0 && v < 1e18 } // NaN fails v >= 0

// Data returns the registry as OPA data rooted at DataKey.
func (r *Registry) Data() (map[string]interface{}, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(b, &obj); err != nil {
		return nil, err
	}
	return map[string]interface{}{DataKey: obj}, nil
}

// Save validates and writes the registry atomically: a temp file in the same
// directory is synced and renamed over the target.
func Save(path string, r *Registry) error {
	if err := r.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".registry-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp file: %w", err)
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("replace registry file: %w", err)
	}
	return nil
}

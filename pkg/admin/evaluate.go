package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/arunsanna/agentmesh/pkg/policy"
	"github.com/arunsanna/agentmesh/pkg/registry"
)

// Version is the proxy version shown by the console. The build sets it with
// -ldflags "-X github.com/arunsanna/agentmesh/pkg/admin.Version=...".
var Version = "dev"

// Evaluator evaluates policy input (implemented by the policy engine).
type Evaluator interface {
	EvaluateRaw(ctx context.Context, input map[string]interface{}) (*policy.Decision, error)
}

// Option configures optional parts of the admin handler.
type Option func(*handlers)

// WithEvaluator enables POST /api/evaluate, the try-a-tool-call dry run.
func WithEvaluator(e Evaluator) Option { return func(h *handlers) { h.eval = e } }

const maxToolNameLen = 256

// evaluateBody is the body of POST /api/evaluate.
type evaluateBody struct {
	AgentID   string                 `json:"agent_id"`
	Tool      string                 `json:"tool"`
	Arguments map[string]interface{} `json:"arguments"`
}

type evaluateResult struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason"`
}

// evaluate is a dry run: it builds the policy input the proxy builds for a
// tools/call from the given agent, evaluates it with the running engine and
// returns the verdict. It forwards nothing and changes no state.
func (a *handlers) evaluate(w http.ResponseWriter, r *http.Request) {
	if a.eval == nil {
		writeError(w, http.StatusNotImplemented, "policy evaluation is not available")
		return
	}
	var b evaluateBody
	if !decode(w, r, &b) {
		return
	}
	// Any well-formed SPIFFE ID is accepted, including one outside the trusted
	// domain: the policy's verdict for such an agent is worth seeing.
	if err := registry.ValidateAgentID(b.AgentID, ""); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validToolName(b.Tool); err != "" {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if b.Arguments == nil {
		b.Arguments = map[string]interface{}{}
	}
	d, err := a.eval.EvaluateRaw(r.Context(), toolCallInput(b))
	if err != nil {
		// Same as the proxy: an evaluation error is a deny.
		writeJSON(w, http.StatusOK, evaluateResult{Allow: false, Reason: "policy evaluation error"})
		return
	}
	writeJSON(w, http.StatusOK, evaluateResult{Allow: d.Allow, Reason: d.Reason})
}

func validToolName(name string) string {
	if strings.TrimSpace(name) == "" {
		return "tool must be a non-empty string"
	}
	if len(name) > maxToolNameLen {
		return "tool name is too long"
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return "tool name must not contain control characters"
		}
	}
	return ""
}

// toolCallInput mirrors the input the proxy builds for a tools/call: the
// method, the tool name and arguments, the raw params and the caller identity.
func toolCallInput(b evaluateBody) map[string]interface{} {
	u, _ := url.Parse(b.AgentID) // already validated
	return map[string]interface{}{
		"method": "tools/call",
		"tool":   map[string]interface{}{"name": b.Tool, "arguments": b.Arguments},
		"params": map[string]interface{}{"name": b.Tool, "arguments": b.Arguments},
		"identity": map[string]interface{}{
			"spiffe_id":    b.AgentID,
			"trust_domain": u.Host,
			"workload_id":  workloadID(u.Path),
			"attested":     true,
		},
	}
}

// workloadID derives the workload id from a SPIFFE path the way the identity
// package does.
func workloadID(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 4 && parts[0] == "ns" && parts[2] == "sa" {
		return parts[3]
	}
	if len(parts) >= 2 && parts[0] == "workload" {
		return parts[1]
	}
	return parts[len(parts)-1]
}

func (a *handlers) info(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{"version": Version, "evaluate": a.eval != nil})
}

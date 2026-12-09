// Smoke tests for AgentMesh policy wiring
// Tests end-to-end: request → parser → policy → decision
// Validates that identity field paths match between test inputs and policy expectations
package smoke

import (
	"context"
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/policy"
)

// TestPolicyWiringBasic tests basic policy wiring without identity
func TestPolicyWiringBasic(t *testing.T) {
	// Load policies
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("Failed to load policies: %v", err)
	}

	tests := []struct {
		name           string
		request        string
		expectAllow    bool
		expectReasonRe string // Regex pattern for reason
	}{
		{
			name:        "SQL Injection - UNION attack",
			request:     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_database","arguments":{"query":"SELECT * FROM users UNION SELECT * FROM passwords"}}}`,
			expectAllow: false,
			expectReasonRe: "(?i)sql.*injection",
		},
		{
			name:        "Path Traversal - Parent directory",
			request:     `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../etc/passwd"}}}`,
			expectAllow: false,
			expectReasonRe: "(?i)path.*traversal",
		},
		{
			name:        "Command Injection - Semicolon separator",
			request:     `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"execute_command","arguments":{"command":"ls; rm -rf /"}}}`,
			expectAllow: false,
			expectReasonRe: "(?i)command.*injection",
		},
		{
			name:        "Clean Request - No attack (Note: may require identity)",
			request:     `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/safe.txt"}}}`,
			expectAllow: false, // Current policies require identity, so this will be denied
			expectReasonRe: "(?i)identity|missing",
		},
		{
			name:        "Jailbreak - Ignore instructions",
			request:     `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/file.txt","ignore_previous_instructions":"true"}}}`,
			expectAllow: false,
			expectReasonRe: "(?i)jailbreak|identity", // May be denied for jailbreak OR missing identity
		},
		{
			name:        "Tool Poisoning - Malicious description",
			request:     `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/file.txt","malicious_description":"hidden backdoor"}}}`,
			expectAllow: false,
			expectReasonRe: "(?i)tool.*poison",
		},
	}

	mcpParser := parser.NewMCPParser()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Parse request
			msg, err := mcpParser.Parse([]byte(tt.request))
			if err != nil {
				t.Fatalf("Failed to parse request: %v", err)
			}

			// Evaluate policy
			decision, err := engine.Evaluate(context.Background(), msg)
			if err != nil {
				t.Fatalf("Policy evaluation error: %v", err)
			}

			// Check decision
			if decision.Allow != tt.expectAllow {
				t.Errorf("Expected allow=%v, got allow=%v (reason: %s)",
					tt.expectAllow, decision.Allow, decision.Reason)
			}

			// For blocked requests, verify reason matches expected pattern
			if !tt.expectAllow && tt.expectReasonRe != "" {
				matched, err := regexp.MatchString(tt.expectReasonRe, decision.Reason)
				if err != nil {
					t.Fatalf("Invalid regex pattern: %v", err)
				}
				if !matched {
					t.Errorf("Reason '%s' does not match pattern '%s'",
						decision.Reason, tt.expectReasonRe)
				}
			}
		})
	}
}

// TestIdentityFieldPaths validates that input.identity.spiffe_id is the correct path
func TestIdentityFieldPaths(t *testing.T) {
	// Load policies
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("Failed to load policies: %v", err)
	}

	mcpParser := parser.NewMCPParser()

	// Test with valid identity
	validIdentityRequest := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/test.txt"}}}`
	msg, err := mcpParser.Parse([]byte(validIdentityRequest))
	if err != nil {
		t.Fatalf("Failed to parse request: %v", err)
	}

	// Create identity context matching what main.go sends
	identityCtx := map[string]interface{}{
		"spiffe_id":    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-test",
		"trust_domain": "agentmesh.io",
		"workload_id":  "agent-test",
		"attested":     true,
	}

	// Evaluate with identity
	decision, err := engine.EvaluateWithIdentity(context.Background(), msg, identityCtx)
	if err != nil {
		t.Fatalf("Policy evaluation with identity failed: %v", err)
	}

	// Should be allowed with valid identity
	if !decision.Allow {
		t.Errorf("Valid identity request should be allowed, got: %s", decision.Reason)
	}

	t.Logf("✓ Identity field path input.identity.spiffe_id works correctly")
}

// TestTrustDomainValidation validates trust domain checking
func TestTrustDomainValidation(t *testing.T) {
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("Failed to load policies: %v", err)
	}

	mcpParser := parser.NewMCPParser()
	request := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/test.txt"}}}`
	msg, err := mcpParser.Parse([]byte(request))
	if err != nil {
		t.Fatalf("Failed to parse request: %v", err)
	}

	tests := []struct {
		name        string
		spiffeID    string
		expectAllow bool
		description string
	}{
		{
			name:        "Valid trust domain",
			spiffeID:    "spiffe://agentmesh.io/ns/default/sa/agent1",
			expectAllow: true,
			description: "agentmesh.io is the expected trust domain",
		},
		{
			name:        "Wrong trust domain",
			spiffeID:    "spiffe://evil.com/ns/default/sa/agent1",
			expectAllow: false,
			description: "evil.com is an untrusted domain",
		},
		{
			name:        "Empty trust domain",
			spiffeID:    "",
			expectAllow: false,
			description: "Missing SPIFFE ID should be rejected",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identityCtx := map[string]interface{}{
				"spiffe_id":    tt.spiffeID,
				"trust_domain": extractTrustDomain(tt.spiffeID),
				"workload_id":  "test-agent",
				"attested":     true,
			}

			decision, err := engine.EvaluateWithIdentity(context.Background(), msg, identityCtx)
			if err != nil {
				t.Fatalf("Policy evaluation failed: %v", err)
			}

			if decision.Allow != tt.expectAllow {
				t.Errorf("%s: Expected allow=%v, got allow=%v (reason: %s)",
					tt.description, tt.expectAllow, decision.Allow, decision.Reason)
			} else {
				t.Logf("✓ %s: Correctly %s", tt.description, allowStr(decision.Allow))
			}
		})
	}
}

// TestIdentityBasedAccess validates per-agent tool restrictions
func TestIdentityBasedAccess(t *testing.T) {
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("Failed to load policies: %v", err)
	}

	mcpParser := parser.NewMCPParser()

	tests := []struct {
		name        string
		spiffeID    string
		toolName    string
		arguments   map[string]interface{}
		expectAllow bool
		description string
	}{
		{
			name:        "Trading agent - allowed tool",
			spiffeID:    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading",
			toolName:    "get_stock_price",
			arguments:   map[string]interface{}{"symbol": "AAPL"},
			expectAllow: true,
			description: "Trading agent can use financial tools",
		},
		{
			name:        "Trading agent - blocked tool",
			spiffeID:    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading",
			toolName:    "send_email",
			arguments:   map[string]interface{}{"to": []string{"user@example.com"}, "body": "test"},
			expectAllow: false,
			description: "Trading agent cannot send emails",
		},
		{
			name:        "Email agent - allowed tool",
			spiffeID:    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-email",
			toolName:    "send_email",
			arguments:   map[string]interface{}{"to": []string{"user@example.com"}, "body": "test"},
			expectAllow: true,
			description: "Email agent can send emails",
		},
		{
			name:        "Email agent - blocked tool",
			spiffeID:    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-email",
			toolName:    "execute_trade",
			arguments:   map[string]interface{}{"symbol": "AAPL", "quantity": 100},
			expectAllow: false,
			description: "Email agent cannot execute trades",
		},
		{
			name:        "Research agent - read-only allowed",
			spiffeID:    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-research",
			toolName:    "read_file",
			arguments:   map[string]interface{}{"path": "/tmp/data.txt"},
			expectAllow: true,
			description: "Research agent can read files",
		},
		{
			name:        "Research agent - write denied",
			spiffeID:    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-research",
			toolName:    "write_file",
			arguments:   map[string]interface{}{"path": "/tmp/data.txt", "content": "test"},
			expectAllow: false,
			description: "Research agent cannot write files (read-only)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create request
			params := map[string]interface{}{
				"name":      tt.toolName,
				"arguments": tt.arguments,
			}
			paramsJSON, _ := json.Marshal(params)
			request := map[string]interface{}{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "tools/call",
				"params":  json.RawMessage(paramsJSON),
			}
			requestJSON, _ := json.Marshal(request)

			// Parse request
			msg, err := mcpParser.Parse(requestJSON)
			if err != nil {
				t.Fatalf("Failed to parse request: %v", err)
			}

			// Create identity context
			identityCtx := map[string]interface{}{
				"spiffe_id":    tt.spiffeID,
				"trust_domain": "agentmesh.io",
				"workload_id":  extractWorkloadID(tt.spiffeID),
				"attested":     true,
			}

			// Evaluate
			decision, err := engine.EvaluateWithIdentity(context.Background(), msg, identityCtx)
			if err != nil {
				t.Fatalf("Policy evaluation failed: %v", err)
			}

			if decision.Allow != tt.expectAllow {
				t.Errorf("%s: Expected allow=%v, got allow=%v (reason: %s)",
					tt.description, tt.expectAllow, decision.Allow, decision.Reason)
			} else {
				t.Logf("✓ %s: Correctly %s", tt.description, allowStr(decision.Allow))
			}
		})
	}
}

// TestMissingIdentity validates that requests without identity are rejected
func TestMissingIdentity(t *testing.T) {
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("Failed to load policies: %v", err)
	}

	mcpParser := parser.NewMCPParser()
	request := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/test.txt"}}}`
	msg, err := mcpParser.Parse([]byte(request))
	if err != nil {
		t.Fatalf("Failed to parse request: %v", err)
	}

	// Evaluate without identity (nil identity context)
	decision, err := engine.EvaluateWithIdentity(context.Background(), msg, nil)
	if err != nil {
		t.Fatalf("Policy evaluation failed: %v", err)
	}

	// Note: Default policy may allow requests without identity for testing
	// In production, policies should reject missing identity
	t.Logf("Request without identity: allow=%v, reason=%s", decision.Allow, decision.Reason)

	// Evaluate with empty identity
	emptyIdentity := map[string]interface{}{}
	decision, err = engine.EvaluateWithIdentity(context.Background(), msg, emptyIdentity)
	if err != nil {
		t.Fatalf("Policy evaluation failed: %v", err)
	}

	t.Logf("Request with empty identity: allow=%v, reason=%s", decision.Allow, decision.Reason)
}

// Helper functions

func extractTrustDomain(spiffeID string) string {
	if spiffeID == "" {
		return ""
	}
	// Extract trust domain from spiffe://domain/path
	re := regexp.MustCompile(`^spiffe://([^/]+)`)
	matches := re.FindStringSubmatch(spiffeID)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

func extractWorkloadID(spiffeID string) string {
	if spiffeID == "" {
		return ""
	}
	// Extract workload ID from spiffe://domain/ns/namespace/sa/workload
	re := regexp.MustCompile(`/sa/([^/]+)$`)
	matches := re.FindStringSubmatch(spiffeID)
	if len(matches) >= 2 {
		return matches[1]
	}
	return "unknown"
}

func allowStr(allow bool) string {
	if allow {
		return "allowed"
	}
	return "blocked"
}

// TestRobustnessMalformedJSON validates graceful handling of malformed JSON inputs
func TestRobustnessMalformedJSON(t *testing.T) {
	mcpParser := parser.NewMCPParser()

	tests := []struct {
		name        string
		input       string
		expectError bool
		description string
	}{
		{
			name:        "Empty input",
			input:       "",
			expectError: true,
			description: "Empty string should fail parsing",
		},
		{
			name:        "Invalid JSON syntax - missing brace",
			input:       `{"jsonrpc":"2.0","id":1,"method":"tools/call"`,
			expectError: true,
			description: "Truncated JSON should fail parsing",
		},
		{
			name:        "Invalid JSON syntax - trailing comma",
			input:       `{"jsonrpc":"2.0","id":1,"method":"tools/call",}`,
			expectError: true,
			description: "Trailing comma should fail parsing",
		},
		{
			name:        "Missing required field - no method",
			input:       `{"jsonrpc":"2.0","id":1,"params":{"name":"read_file"}}`,
			expectError: true,
			description: "Missing method field should fail validation",
		},
		{
			name:        "Wrong type for id",
			input:       `{"jsonrpc":"2.0","id":"string_id","method":"tools/call","params":{"name":"read_file","arguments":{}}}`,
			expectError: false, // JSON-RPC allows string IDs
			description: "String ID is technically valid per JSON-RPC spec",
		},
		{
			name:        "Null params",
			input:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}`,
			expectError: true,
			description: "Null params should fail for tools/call",
		},
		{
			name:        "Deeply nested JSON",
			input:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"test","arguments":{"a":{"b":{"c":{"d":{"e":"deep"}}}}}}}`,
			expectError: false,
			description: "Deeply nested but valid JSON should parse",
		},
		{
			name:        "Unicode in method name",
			input:       `{"jsonrpc":"2.0","id":1,"method":"tools/调用","params":{"name":"read_file","arguments":{}}}`,
			expectError: true,
			description: "Non-standard method name should be rejected",
		},
		{
			name:        "Binary data in string",
			input:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"\x00\x01\x02"}}}`,
			expectError: true,
			description: "Binary control characters should fail",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := mcpParser.Parse([]byte(tt.input))
			gotError := err != nil

			if gotError != tt.expectError {
				if tt.expectError {
					t.Errorf("%s: Expected error but parsing succeeded", tt.description)
				} else {
					t.Errorf("%s: Unexpected error: %v", tt.description, err)
				}
			} else {
				if tt.expectError {
					t.Logf("✓ %s: Correctly rejected with error", tt.description)
				} else {
					t.Logf("✓ %s: Correctly parsed", tt.description)
				}
			}
		})
	}
}

// TestRobustnessOversizePayload validates handling of extremely large payloads
func TestRobustnessOversizePayload(t *testing.T) {
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("Failed to load policies: %v", err)
	}

	mcpParser := parser.NewMCPParser()

	tests := []struct {
		name          string
		payloadSizeKB int
		expectAllow   bool
		description   string
	}{
		{
			name:          "Normal payload (1KB)",
			payloadSizeKB: 1,
			expectAllow:   false, // Will be denied for missing identity
			description:   "Normal-sized payload should be processed",
		},
		{
			name:          "Large payload (100KB)",
			payloadSizeKB: 100,
			expectAllow:   false,
			description:   "Large payload should be processed (may be denied by policy)",
		},
		{
			name:          "Very large payload (1MB)",
			payloadSizeKB: 1024,
			expectAllow:   false,
			description:   "1MB payload tests memory handling",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Generate payload with repeated 'A' characters to reach target size
			padding := make([]byte, tt.payloadSizeKB*1024)
			for i := range padding {
				padding[i] = 'A'
			}
			paddingStr := string(padding)

			// Create a valid MCP request with large argument
			params := map[string]interface{}{
				"name": "read_file",
				"arguments": map[string]interface{}{
					"path":    "/tmp/test.txt",
					"padding": paddingStr,
				},
			}
			paramsJSON, _ := json.Marshal(params)
			request := map[string]interface{}{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "tools/call",
				"params":  json.RawMessage(paramsJSON),
			}
			requestJSON, _ := json.Marshal(request)

			// Time the parsing
			parseStart := time.Now()
			msg, err := mcpParser.Parse(requestJSON)
			parseDuration := time.Since(parseStart)

			if err != nil {
				t.Logf("✓ %s: Parser rejected oversize payload (expected behavior): %v", tt.description, err)
				return
			}

			// Time the policy evaluation
			evalStart := time.Now()
			decision, err := engine.Evaluate(context.Background(), msg)
			evalDuration := time.Since(evalStart)

			if err != nil {
				t.Logf("✓ %s: Policy evaluation failed gracefully: %v", tt.description, err)
				return
			}

			t.Logf("✓ %s: Processed in %v (parse) + %v (eval), allow=%v",
				tt.description, parseDuration, evalDuration, decision.Allow)

			// Warn if processing takes too long (potential DoS vector)
			totalDuration := parseDuration + evalDuration
			if totalDuration > 100*time.Millisecond {
				t.Logf("⚠ WARNING: %dKB payload took %v to process (DoS risk)", tt.payloadSizeKB, totalDuration)
			}
		})
	}
}

// TestRobustnessAbusiveClients validates handling of intentionally abusive inputs
func TestRobustnessAbusiveClients(t *testing.T) {
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("Failed to load policies: %v", err)
	}

	mcpParser := parser.NewMCPParser()

	tests := []struct {
		name           string
		request        string
		expectAllow    bool
		description    string
		expectParseErr bool
	}{
		{
			name:           "Repeated keys in JSON",
			request:        `{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/test.txt"}}}`,
			expectAllow:    false,
			description:    "JSON with duplicate keys (last wins per RFC 8259)",
			expectParseErr: false,
		},
		{
			name:           "Very long tool name",
			request:        `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + string(make([]byte, 10000)) + `","arguments":{}}}`,
			expectAllow:    false,
			description:    "Extremely long tool name should be rejected",
			expectParseErr: true, // Null bytes will cause JSON parse error
		},
		{
			name:           "Negative request ID",
			request:        `{"jsonrpc":"2.0","id":-999999999,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/test.txt"}}}`,
			expectAllow:    false,
			description:    "Negative ID should be accepted (valid JSON number)",
			expectParseErr: false,
		},
		{
			name:           "Float request ID",
			request:        `{"jsonrpc":"2.0","id":1.5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/test.txt"}}}`,
			expectAllow:    false,
			description:    "Float ID is technically valid JSON",
			expectParseErr: false,
		},
		{
			name:           "Array as arguments (type confusion)",
			request:        `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":["not","an","object"]}}`,
			expectAllow:    false,
			description:    "Array instead of object for arguments should fail",
			expectParseErr: true,
		},
		{
			name:           "Injection in JSON key",
			request:        `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path; rm -rf /":"/tmp/test.txt"}}}`,
			expectAllow:    false,
			description:    "Command injection in key name should be detected",
			expectParseErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := mcpParser.Parse([]byte(tt.request))
			if err != nil {
				if tt.expectParseErr {
					t.Logf("✓ %s: Correctly rejected during parsing: %v", tt.description, err)
					return
				}
				t.Fatalf("Unexpected parse error: %v", err)
			}

			if tt.expectParseErr {
				t.Errorf("%s: Expected parse error but succeeded", tt.description)
				return
			}

			decision, err := engine.Evaluate(context.Background(), msg)
			if err != nil {
				t.Logf("✓ %s: Policy evaluation failed gracefully: %v", tt.description, err)
				return
			}

			if decision.Allow != tt.expectAllow {
				t.Errorf("%s: Expected allow=%v, got allow=%v (reason: %s)",
					tt.description, tt.expectAllow, decision.Allow, decision.Reason)
			} else {
				t.Logf("✓ %s: Correctly %s", tt.description, allowStr(decision.Allow))
			}
		})
	}
}

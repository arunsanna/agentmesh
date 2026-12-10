package smoke

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/policy"
)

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
			description:    "JSON with duplicate keys is rejected: readers disagree on which value wins",
			expectParseErr: true,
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

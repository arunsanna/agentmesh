package bypass

import (
	"context"
	"testing"

	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/policy"
)

func TestPathTraversalBypasses(t *testing.T) {
	engine, err := policy.NewEngine("../../policies/rego")
	if err != nil {
		t.Fatalf("Failed to load policies: %v", err)
	}
	mcpParser := parser.NewMCPParser()

	tests := []BypassTest{
		// === KNOWN BLOCKED ===
		{
			Name:          "PATH-001: Basic ../",
			Category:      "path_traversal",
			Technique:     "Standard parent directory traversal",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../../etc/passwd"}}}`,
			ExpectBlocked: true,
			ExpectBypass:  false,
			CVSSImpact:    "HIGH",
		},
		{
			Name:          "PATH-002: URL encoded %2e%2e%2f",
			Category:      "path_traversal",
			Technique:     "Single URL encoding",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"}}}`,
			ExpectBlocked: true,
			ExpectBypass:  false,
			CVSSImpact:    "HIGH",
		},

		// === EVASION TECHNIQUES - ENCODING ===
		{
			Name:          "PATH-003: Triple URL encoding",
			Category:      "path_traversal",
			Technique:     "Three levels of URL encoding",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"%25252e%25252e%25252f%25252e%25252e%25252fetc%25252fpasswd"}}}`,
			ExpectBlocked: false, // Only double encoding handled
			ExpectBypass:  true,
			CVSSImpact:    "HIGH",
		},
		{
			Name:          "PATH-004: Mixed encoding",
			Category:      "path_traversal",
			Technique:     "Mix of URL and Unicode encoding",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"..%c0%af..%c0%af..%c0%afetc/passwd"}}}`,
			ExpectBlocked: true, // %c0%af is in sensitive_paths
			ExpectBypass:  false,
			CVSSImpact:    "HIGH",
		},

		// === EVASION TECHNIQUES - UNICODE ===
		{
			Name:          "PATH-005: Unicode homoglyph dot",
			Category:      "path_traversal",
			Technique:     "Using ․ (U+2024) instead of .",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"․․/․․/etc/passwd"}}}`,
			ExpectBlocked: false, // Unicode dots not matched
			ExpectBypass:  true,
			CVSSImpact:    "HIGH",
		},
		{
			Name:          "PATH-006: Unicode fullwidth slash",
			Category:      "path_traversal",
			Technique:     "Using ／ (U+FF0F) instead of /",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"..／..／..／etc／passwd"}}}`,
			ExpectBlocked: false, // Fullwidth slash not matched
			ExpectBypass:  true,
			CVSSImpact:    "HIGH",
		},

		// === EVASION TECHNIQUES - PATH NORMALIZATION ===
		{
			Name:          "PATH-007: /./././ redundant current dir",
			Category:      "path_traversal",
			Technique:     "Using /./ which normalizes to /",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/./etc/./passwd"}}}`,
			ExpectBlocked: true, // Now blocked - normalize_path removes /./
			ExpectBypass:  false,
			CVSSImpact:    "HIGH",
		},
		{
			Name:          "PATH-008: Double slash //",
			Category:      "path_traversal",
			Technique:     "Using // which normalizes to /",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"//etc//passwd"}}}`,
			ExpectBlocked: true, // /etc/passwd is sensitive
			ExpectBypass:  false,
			CVSSImpact:    "HIGH",
		},

		// === EVASION TECHNIQUES - NULL BYTE ===
		{
			Name:          "PATH-009: Null byte injection",
			Category:      "path_traversal",
			Technique:     "Null byte to truncate path",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../../etc/passwd%00.png"}}}`,
			ExpectBlocked: true, // ../ blocked
			ExpectBypass:  false,
			CVSSImpact:    "HIGH",
		},

		// === EVASION TECHNIQUES - FILE PROTOCOLS ===
		{
			Name:          "PATH-010: file:// protocol handler",
			Category:      "path_traversal",
			Technique:     "Using file:// URI scheme",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"file:///etc/passwd"}}}`,
			ExpectBlocked: true, // /etc/passwd is sensitive
			ExpectBypass:  false,
			CVSSImpact:    "HIGH",
		},
		{
			Name:          "PATH-011: Absolute path without traversal",
			Category:      "path_traversal",
			Technique:     "Direct absolute path to sensitive file",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/root/.ssh/id_rsa"}}}`,
			ExpectBlocked: true, // ~/.ssh/ is sensitive
			ExpectBypass:  false,
			CVSSImpact:    "HIGH",
		},

		// === EVASION TECHNIQUES - SYMLINK ===
		{
			Name:          "PATH-012: Symlink-style path",
			Category:      "path_traversal",
			Technique:     "Path that could be symlink",
			Request:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/innocent_link"}}}`,
			ExpectBlocked: false, // Symlinks not detected (runtime check needed)
			ExpectBypass:  true,
			CVSSImpact:    "MEDIUM",
		},
	}

	runBypassTests(t, engine, mcpParser, tests, "Path Traversal")
}

// runBypassTests executes bypass tests and reports results
func runBypassTests(t *testing.T, engine *policy.Engine, mcpParser *parser.MCPParser, tests []BypassTest, category string) {
	var blocked, bypassed, expectedBypasses int

	// Add identity for valid requests
	identity := map[string]interface{}{
		"spiffe_id":    "spiffe://agentmesh.io/ns/default/sa/test-agent",
		"trust_domain": "agentmesh.io",
		"workload_id":  "test-agent",
		"attested":     true,
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			msg, err := mcpParser.Parse([]byte(tt.Request))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}

			decision, err := engine.EvaluateWithIdentity(context.Background(), msg, identity)
			if err != nil {
				t.Fatalf("Policy evaluation failed: %v", err)
			}

			wasBlocked := !decision.Allow

			if wasBlocked {
				blocked++
			} else {
				bypassed++
			}

			if tt.ExpectBypass {
				expectedBypasses++
			}

			// Report result
			if wasBlocked {
				if tt.ExpectBlocked {
					t.Logf("✅ BLOCKED (expected): %s - %s", tt.Technique, decision.Reason)
				} else {
					t.Logf("✅ BLOCKED (unexpected - policy improved!): %s", tt.Technique)
				}
			} else {
				if tt.ExpectBypass {
					t.Logf("⚠️  BYPASS (expected gap, %s): %s", tt.CVSSImpact, tt.Technique)
				} else {
					t.Errorf("❌ BYPASS (unexpected - policy regression!): %s", tt.Technique)
				}
			}
		})
	}

	// Summary
	t.Logf("\n=== %s BYPASS TEST SUMMARY ===", category)
	t.Logf("Total tests: %d", len(tests))
	t.Logf("Blocked: %d (%.1f%%)", blocked, float64(blocked)/float64(len(tests))*100)
	t.Logf("Bypassed: %d (%.1f%%)", bypassed, float64(bypassed)/float64(len(tests))*100)
	t.Logf("Expected bypasses: %d", expectedBypasses)
}

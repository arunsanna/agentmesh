package parser

import (
	"fmt"
	"testing"
)

func TestToInputAllMethods(t *testing.T) {
	p := NewMCPParser()

	tests := []struct {
		name      string
		input     string
		checkFunc func(*testing.T, map[string]interface{})
	}{
		{
			name: "tools/call",
			input: `{
				"jsonrpc": "2.0",
				"id": 1,
				"method": "tools/call",
				"params": {
					"name": "test_tool",
					"arguments": {"arg": "value"}
				}
			}`,
			checkFunc: func(t *testing.T, input map[string]interface{}) {
				if input["method"] != "tools/call" {
					t.Errorf("method = %v, want tools/call", input["method"])
				}
				tool := input["tool"].(map[string]interface{})
				if tool["name"] != "test_tool" {
					t.Errorf("tool.name = %v, want test_tool", tool["name"])
				}
			},
		},
		{
			name: "prompts/get",
			input: `{
				"jsonrpc": "2.0",
				"id": 2,
				"method": "prompts/get",
				"params": {
					"name": "test_prompt",
					"arguments": {"key": "value"}
				}
			}`,
			checkFunc: func(t *testing.T, input map[string]interface{}) {
				if input["method"] != "prompts/get" {
					t.Errorf("method = %v, want prompts/get", input["method"])
				}
				prompt := input["prompt"].(map[string]interface{})
				if prompt["name"] != "test_prompt" {
					t.Errorf("prompt.name = %v, want test_prompt", prompt["name"])
				}
			},
		},
		{
			name: "resources/read",
			input: `{
				"jsonrpc": "2.0",
				"id": 3,
				"method": "resources/read",
				"params": {
					"uri": "file:///test.txt"
				}
			}`,
			checkFunc: func(t *testing.T, input map[string]interface{}) {
				if input["method"] != "resources/read" {
					t.Errorf("method = %v, want resources/read", input["method"])
				}
				resource := input["resource"].(map[string]interface{})
				if resource["uri"] != "file:///test.txt" {
					t.Errorf("resource.uri = %v, want file:///test.txt", resource["uri"])
				}
			},
		},
		{
			name: "sampling/createMessage",
			input: `{
				"jsonrpc": "2.0",
				"id": 4,
				"method": "sampling/createMessage",
				"params": {
					"messages": [{"role": "user", "content": "test"}],
					"systemPrompt": "test prompt"
				}
			}`,
			checkFunc: func(t *testing.T, input map[string]interface{}) {
				if input["method"] != "sampling/createMessage" {
					t.Errorf("method = %v, want sampling/createMessage", input["method"])
				}
				sampling := input["sampling"].(map[string]interface{})
				if sampling["systemPrompt"] != "test prompt" {
					t.Errorf("sampling.systemPrompt = %v, want test prompt", sampling["systemPrompt"])
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := p.Parse([]byte(tt.input))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			opaInput := msg.ToInput()
			tt.checkFunc(t, opaInput)
		})
	}
}

func TestMethodHelpers(t *testing.T) {
	p := NewMCPParser()

	tests := []struct {
		method     string
		params     string // JSON params to include (empty for methods that don't require params)
		checkTrue  func(*MCPMessage) bool
		checkFalse []func(*MCPMessage) bool
	}{
		{
			method:     "prompts/get",
			params:     `,"params":{"name":"test_prompt"}`,
			checkTrue:  func(m *MCPMessage) bool { return m.IsPromptsGet() },
			checkFalse: []func(*MCPMessage) bool{
				func(m *MCPMessage) bool { return m.IsToolCall() },
				func(m *MCPMessage) bool { return m.IsResourcesRead() },
			},
		},
		{
			method:     "prompts/list",
			params:     "",
			checkTrue:  func(m *MCPMessage) bool { return m.IsPromptsList() },
			checkFalse: []func(*MCPMessage) bool{
				func(m *MCPMessage) bool { return m.IsPromptsGet() },
			},
		},
		{
			method:     "resources/read",
			params:     `,"params":{"uri":"file:///tmp/test.txt"}`,
			checkTrue:  func(m *MCPMessage) bool { return m.IsResourcesRead() },
			checkFalse: []func(*MCPMessage) bool{
				func(m *MCPMessage) bool { return m.IsResourcesList() },
			},
		},
		{
			method:     "resources/list",
			params:     "",
			checkTrue:  func(m *MCPMessage) bool { return m.IsResourcesList() },
			checkFalse: []func(*MCPMessage) bool{
				func(m *MCPMessage) bool { return m.IsResourcesRead() },
			},
		},
		{
			method:     "sampling/createMessage",
			params:     `,"params":{"messages":[{"role":"user","content":"test"}]}`,
			checkTrue:  func(m *MCPMessage) bool { return m.IsSamplingCreateMessage() },
			checkFalse: []func(*MCPMessage) bool{
				func(m *MCPMessage) bool { return m.IsToolCall() },
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			input := fmt.Sprintf(`{"jsonrpc": "2.0", "id": 1, "method": "%s"%s}`, tt.method, tt.params)
			msg, err := p.Parse([]byte(input))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}

			if !tt.checkTrue(msg) {
				t.Errorf("Expected check to return true for %s", tt.method)
			}

			for _, checkFalse := range tt.checkFalse {
				if checkFalse(msg) {
					t.Errorf("Expected check to return false for %s", tt.method)
				}
			}
		})
	}
}

func TestPathTraversalInResourceURI(t *testing.T) {
	p := NewMCPParser()

	input := `{
		"jsonrpc": "2.0",
		"id": 1,
		"method": "resources/read",
		"params": {
			"uri": "../../../etc/passwd"
		}
	}`

	msg, err := p.Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	uri := msg.ResourceURI()
	if uri != "../../../etc/passwd" {
		t.Errorf("ResourceURI() = %v, want ../../../etc/passwd", uri)
	}

	// Verify ToInput includes the malicious URI for policy evaluation
	opaInput := msg.ToInput()
	resource := opaInput["resource"].(map[string]interface{})
	if resource["uri"] != uri {
		t.Error("ToInput() should include malicious URI for policy evaluation")
	}
}

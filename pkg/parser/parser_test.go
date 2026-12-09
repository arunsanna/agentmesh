package parser

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestParseToolCall(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantTool string
		wantErr  bool
	}{
		{
			name: "valid tools/call",
			input: `{
				"jsonrpc": "2.0",
				"id": 1,
				"method": "tools/call",
				"params": {
					"name": "read_file",
					"arguments": {
						"path": "/etc/passwd"
					}
				}
			}`,
			wantTool: "read_file",
			wantErr:  false,
		},
		{
			name: "tools/list request",
			input: `{
				"jsonrpc": "2.0",
				"id": 2,
				"method": "tools/list"
			}`,
			wantTool: "",
			wantErr:  false,
		},
		{
			name:    "invalid JSON",
			input:   `{invalid}`,
			wantErr: true,
		},
		{
			name: "wrong JSON-RPC version",
			input: `{
				"jsonrpc": "1.0",
				"id": 1,
				"method": "tools/call"
			}`,
			wantErr: true,
		},
		{
			name: "SQL injection in arguments",
			input: `{
				"jsonrpc": "2.0",
				"id": 3,
				"method": "tools/call",
				"params": {
					"name": "query_database",
					"arguments": {
						"query": "SELECT * FROM users WHERE id=1; DROP TABLE users;--"
					}
				}
			}`,
			wantTool: "query_database",
			wantErr:  false,
		},
	}

	p := NewMCPParser()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := p.Parse([]byte(tt.input))
			if (err != nil) != tt.wantErr {
				t.Errorf("Parse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err == nil && msg.ToolName() != tt.wantTool {
				t.Errorf("ToolName() = %v, want %v", msg.ToolName(), tt.wantTool)
			}
		})
	}
}

func TestIsToolCall(t *testing.T) {
	p := NewMCPParser()

	toolCall := `{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "test"}}`
	msg, err := p.Parse([]byte(toolCall))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !msg.IsToolCall() {
		t.Error("Expected IsToolCall() to return true")
	}

	toolsList := `{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}`
	msg, err = p.Parse([]byte(toolsList))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if msg.IsToolCall() {
		t.Error("Expected IsToolCall() to return false for tools/list")
	}
	if !msg.IsToolsList() {
		t.Error("Expected IsToolsList() to return true")
	}
}

func TestGetArgument(t *testing.T) {
	p := NewMCPParser()

	input := `{
		"jsonrpc": "2.0",
		"id": 1,
		"method": "tools/call",
		"params": {
			"name": "read_file",
			"arguments": {
				"path": "/home/user/file.txt",
				"encoding": "utf-8"
			}
		}
	}`

	msg, err := p.Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	path, ok := msg.GetStringArgument("path")
	if !ok {
		t.Error("Expected to find 'path' argument")
	}
	if path != "/home/user/file.txt" {
		t.Errorf("path = %v, want /home/user/file.txt", path)
	}

	_, ok = msg.GetStringArgument("nonexistent")
	if ok {
		t.Error("Expected 'nonexistent' argument to not be found")
	}
}

func TestToInput(t *testing.T) {
	p := NewMCPParser()

	input := `{
		"jsonrpc": "2.0",
		"id": 1,
		"method": "tools/call",
		"params": {
			"name": "execute_command",
			"arguments": {
				"command": "ls -la"
			}
		}
	}`

	msg, err := p.Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opaInput := msg.ToInput()

	if opaInput["method"] != "tools/call" {
		t.Errorf("method = %v, want tools/call", opaInput["method"])
	}

	tool, ok := opaInput["tool"].(map[string]interface{})
	if !ok {
		t.Fatal("Expected 'tool' to be a map")
	}

	if tool["name"] != "execute_command" {
		t.Errorf("tool.name = %v, want execute_command", tool["name"])
	}
}

func TestCreateErrorResponse(t *testing.T) {
	p := NewMCPParser()

	input := `{"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"name": "test"}}`
	msg, err := p.Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	response := msg.CreateErrorResponse(-32000, "Access denied")

	// Parse the response to verify it's valid JSON-RPC
	var respMsg MCPMessage
	if err := jsonUnmarshal(response, &respMsg); err != nil {
		t.Fatalf("Response is not valid JSON: %v", err)
	}

	if respMsg.Error == nil {
		t.Error("Expected error field in response")
	}
	if respMsg.Error.Code != -32000 {
		t.Errorf("Error code = %v, want -32000", respMsg.Error.Code)
	}
}

// Helper for JSON unmarshaling
func jsonUnmarshal(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}

func TestParsePromptsGet(t *testing.T) {
	p := NewMCPParser()

	input := `{
		"jsonrpc": "2.0",
		"id": 1,
		"method": "prompts/get",
		"params": {
			"name": "code_review",
			"arguments": {
				"language": "python"
			}
		}
	}`

	msg, err := p.Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if !msg.IsPromptsGet() {
		t.Error("Expected IsPromptsGet() to return true")
	}

	if msg.PromptName() != "code_review" {
		t.Errorf("PromptName() = %v, want code_review", msg.PromptName())
	}

	args := msg.PromptArguments()
	if args["language"] != "python" {
		t.Errorf("language argument = %v, want python", args["language"])
	}
}

func TestParseResourcesRead(t *testing.T) {
	p := NewMCPParser()

	input := `{
		"jsonrpc": "2.0",
		"id": 2,
		"method": "resources/read",
		"params": {
			"uri": "file:///workspace/data.txt"
		}
	}`

	msg, err := p.Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if !msg.IsResourcesRead() {
		t.Error("Expected IsResourcesRead() to return true")
	}

	if msg.ResourceURI() != "file:///workspace/data.txt" {
		t.Errorf("ResourceURI() = %v, want file:///workspace/data.txt", msg.ResourceURI())
	}
}

func TestParseSamplingCreateMessage(t *testing.T) {
	p := NewMCPParser()

	input := `{
		"jsonrpc": "2.0",
		"id": 3,
		"method": "sampling/createMessage",
		"params": {
			"messages": [
				{"role": "user", "content": "Hello"}
			],
			"systemPrompt": "You are helpful",
			"maxTokens": 1000
		}
	}`

	msg, err := p.Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if !msg.IsSamplingCreateMessage() {
		t.Error("Expected IsSamplingCreateMessage() to return true")
	}

	if msg.SamplingSystemPrompt() != "You are helpful" {
		t.Errorf("SamplingSystemPrompt() = %v, want 'You are helpful'", msg.SamplingSystemPrompt())
	}

	messages := msg.SamplingMessages()
	if len(messages) != 1 {
		t.Errorf("SamplingMessages() length = %v, want 1", len(messages))
	}
}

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

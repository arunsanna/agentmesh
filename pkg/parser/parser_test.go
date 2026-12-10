package parser

import (
	"encoding/json"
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

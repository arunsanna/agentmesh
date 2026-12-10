// Package parser provides MCP JSON-RPC message parsing
package parser

import (
	"encoding/json"
	"fmt"
	"regexp"
)

// MCPParser parses MCP JSON-RPC messages
type MCPParser struct{}

// NewMCPParser creates a new MCP parser
func NewMCPParser() *MCPParser {
	return &MCPParser{}
}

// validMethodPattern matches valid MCP method names (ASCII only, format: category/action)
var validMethodPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*/[a-zA-Z][a-zA-Z0-9_]*$`)

// knownMCPMethods lists all known MCP methods
var knownMCPMethods = map[string]bool{
	"tools/call":              true,
	"tools/list":              true,
	"prompts/get":             true,
	"prompts/list":            true,
	"resources/read":          true,
	"resources/list":          true,
	"resources/subscribe":     true,
	"resources/unsubscribe":   true,
	"sampling/createMessage":  true,
	"logging/setLevel":        true,
	"completion/complete":     true,
	"initialize":              true,
	"ping":                    true,
	"notifications/cancelled": true,
	"notifications/progress":  true,
	"notifications/initialized":            true,
	"notifications/message":                true,
	"notifications/roots/list_changed":     true,
	"notifications/resources/updated":      true,
	"notifications/resources/list_changed": true,
	"notifications/tools/list_changed":     true,
	"notifications/prompts/list_changed":   true,
	"roots/list":                           true,
	"resources/templates/list":             true,
	"elicitation/create":                   true,
}

// methodsRequiringParams lists methods that must have non-null params
var methodsRequiringParams = map[string]bool{
	"tools/call":             true,
	"prompts/get":            true,
	"resources/read":         true,
	"resources/subscribe":    true,
	"resources/unsubscribe":  true,
	"sampling/createMessage": true,
}

// MCPMessage represents a parsed MCP JSON-RPC message
type MCPMessage struct {
	raw                 []byte
	rawID               json.RawMessage
	response            bool
	JSONRPC             string          `json:"jsonrpc"`
	ID                  interface{}     `json:"id,omitempty"`
	Method              string          `json:"method,omitempty"`
	Params              json.RawMessage `json:"params,omitempty"`
	Result              json.RawMessage `json:"result,omitempty"`
	Error               *RPCError       `json:"error,omitempty"`
	parsedToolCall      *ToolCallParams
	parsedPromptsGet    *PromptsGetParams
	parsedResourcesRead *ResourcesReadParams
	parsedSampling      *SamplingCreateMessageParams
}

// RPCError represents a JSON-RPC error
type RPCError struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

// ToolCallParams represents parameters for a tools/call request
type ToolCallParams struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments,omitempty"`
}

// PromptsGetParams represents parameters for a prompts/get request
type PromptsGetParams struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments,omitempty"`
}

// ResourcesReadParams represents parameters for a resources/read request
type ResourcesReadParams struct {
	URI string `json:"uri"`
}

// SamplingCreateMessageParams represents parameters for a sampling/createMessage request
type SamplingCreateMessageParams struct {
	Messages     []map[string]interface{} `json:"messages"`
	ModelPrefs   map[string]interface{}   `json:"modelPreferences,omitempty"`
	SystemPrompt string                   `json:"systemPrompt,omitempty"`
	MaxTokens    int                      `json:"maxTokens,omitempty"`
}

// Parse parses a request or notification (a message with a method) with
// strict validation.
func (p *MCPParser) Parse(data []byte) (*MCPMessage, error) {
	msg, err := p.ParseMessage(data)
	if err != nil {
		return nil, err
	}
	if msg.response {
		return nil, fmt.Errorf("missing required field: method")
	}
	return msg, nil
}

// ParseMessage parses any message after the strict checks: a request or
// notification (method, no result or error) or a response (result or error,
// no method). Anything else is an error.
func (p *MCPParser) ParseMessage(data []byte) (*MCPMessage, error) {
	keys, err := scanStrict(data)
	if err != nil {
		return nil, err
	}
	hasResp := keys["result"] || keys["error"]
	switch {
	case keys["method"] && hasResp:
		return nil, fmt.Errorf("message carries both method and result/error")
	case keys["method"]:
		return p.parseRequest(data)
	case hasResp:
		return p.parseResponse(data)
	}
	return nil, fmt.Errorf("message has neither method nor result/error")
}

func (p *MCPParser) parseRequest(data []byte) (*MCPMessage, error) {
	var msg MCPMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC: %w", err)
	}

	if msg.JSONRPC != "2.0" {
		return nil, fmt.Errorf("unsupported JSON-RPC version: %s", msg.JSONRPC)
	}

	// Validate method field is present and non-empty
	if msg.Method == "" {
		return nil, fmt.Errorf("missing required field: method")
	}

	// Validate method name format (ASCII only, no Unicode)
	if !knownMCPMethods[msg.Method] && !validMethodPattern.MatchString(msg.Method) {
		return nil, fmt.Errorf("invalid method name: %s (must be ASCII format: category/action)", msg.Method)
	}

	// Validate params for methods that require them
	if methodsRequiringParams[msg.Method] {
		if len(msg.Params) == 0 || string(msg.Params) == "null" {
			return nil, fmt.Errorf("method %s requires non-null params", msg.Method)
		}
	}

	if err := checkParamKeys(msg.Method, msg.Params); err != nil {
		return nil, err
	}

	msg.raw = data
	msg.rawID = extractRawID(data)

	// Pre-parse method-specific params with strict type validation
	if len(msg.Params) > 0 && string(msg.Params) != "null" {
		switch msg.Method {
		case "tools/call":
			params, err := parseToolCallParams(msg.Params)
			if err != nil {
				return nil, fmt.Errorf("invalid tools/call params: %w", err)
			}
			msg.parsedToolCall = params
		case "prompts/get":
			var params PromptsGetParams
			if err := json.Unmarshal(msg.Params, &params); err == nil {
				msg.parsedPromptsGet = &params
			}
		case "resources/read":
			var params ResourcesReadParams
			if err := json.Unmarshal(msg.Params, &params); err == nil {
				msg.parsedResourcesRead = &params
			}
		case "sampling/createMessage":
			var params SamplingCreateMessageParams
			if err := json.Unmarshal(msg.Params, &params); err == nil {
				msg.parsedSampling = &params
			}
		}
	}

	return &msg, nil
}

// ParseResponse parses a JSON-RPC response (result or error, no method).
func (p *MCPParser) ParseResponse(data []byte) (*MCPMessage, error) {
	msg, err := p.ParseMessage(data)
	if err != nil {
		return nil, err
	}
	if !msg.response {
		return nil, fmt.Errorf("not a response: method %q present", msg.Method)
	}
	return msg, nil
}

func (p *MCPParser) parseResponse(data []byte) (*MCPMessage, error) {
	var msg MCPMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC: %w", err)
	}
	if msg.JSONRPC != "2.0" {
		return nil, fmt.Errorf("unsupported JSON-RPC version: %s", msg.JSONRPC)
	}
	msg.response = true
	msg.raw = data
	msg.rawID = extractRawID(data)
	return &msg, nil
}

// IsResponse reports whether the message is a response (result or error, no method).
func (m *MCPMessage) IsResponse() bool {
	return m.response
}

// extractRawID returns the id member exactly as sent, or nil when absent.
func extractRawID(data []byte) json.RawMessage {
	var probe struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(data, &probe) != nil {
		return nil
	}
	return probe.ID
}

// RawID returns the JSON-RPC id exactly as sent (nil when absent).
func (m *MCPMessage) RawID() json.RawMessage {
	return m.rawID
}

// IsKnownMethod reports whether the method is one of the known MCP methods.
func (m *MCPMessage) IsKnownMethod() bool {
	return knownMCPMethods[m.Method]
}

// parseToolCallParams parses tools/call params with strict type validation
func parseToolCallParams(data json.RawMessage) (*ToolCallParams, error) {
	// First unmarshal to generic map to check types
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("params must be an object: %w", err)
	}

	// Check for required "name" field
	name, ok := raw["name"]
	if !ok {
		return nil, fmt.Errorf("missing required field: name")
	}
	nameStr, ok := name.(string)
	if !ok {
		return nil, fmt.Errorf("name must be a string, got %T", name)
	}

	// Check "arguments" field type if present
	var arguments map[string]interface{}
	if args, exists := raw["arguments"]; exists && args != nil {
		var ok bool
		arguments, ok = args.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("arguments must be an object, got %T (type confusion attack detected)", args)
		}
	}

	return &ToolCallParams{
		Name:      nameStr,
		Arguments: arguments,
	}, nil
}

// IsToolCall returns true if this is a tools/call request
func (m *MCPMessage) IsToolCall() bool {
	return m.Method == "tools/call"
}

// IsToolsList returns true if this is a tools/list request
func (m *MCPMessage) IsToolsList() bool {
	return m.Method == "tools/list"
}

// IsResourceCall returns true if this is a resources/* request
func (m *MCPMessage) IsResourceCall() bool {
	return len(m.Method) > 10 && m.Method[:10] == "resources/"
}

// IsPromptsGet returns true if this is a prompts/get request
func (m *MCPMessage) IsPromptsGet() bool {
	return m.Method == "prompts/get"
}

// IsPromptsList returns true if this is a prompts/list request
func (m *MCPMessage) IsPromptsList() bool {
	return m.Method == "prompts/list"
}

// IsResourcesRead returns true if this is a resources/read request
func (m *MCPMessage) IsResourcesRead() bool {
	return m.Method == "resources/read"
}

// IsResourcesList returns true if this is a resources/list request
func (m *MCPMessage) IsResourcesList() bool {
	return m.Method == "resources/list"
}

// IsSamplingCreateMessage returns true if this is a sampling/createMessage request
func (m *MCPMessage) IsSamplingCreateMessage() bool {
	return m.Method == "sampling/createMessage"
}

// ToolName returns the tool name for tools/call requests
func (m *MCPMessage) ToolName() string {
	if m.parsedToolCall != nil {
		return m.parsedToolCall.Name
	}
	return ""
}

// ToolArguments returns the tool arguments for tools/call requests
func (m *MCPMessage) ToolArguments() map[string]interface{} {
	if m.parsedToolCall != nil {
		return m.parsedToolCall.Arguments
	}
	return nil
}

// PromptName returns the prompt name for prompts/get requests
func (m *MCPMessage) PromptName() string {
	if m.parsedPromptsGet != nil {
		return m.parsedPromptsGet.Name
	}
	return ""
}

// PromptArguments returns the prompt arguments for prompts/get requests
func (m *MCPMessage) PromptArguments() map[string]interface{} {
	if m.parsedPromptsGet != nil {
		return m.parsedPromptsGet.Arguments
	}
	return nil
}

// ResourceURI returns the URI for resources/read requests
func (m *MCPMessage) ResourceURI() string {
	if m.parsedResourcesRead != nil {
		return m.parsedResourcesRead.URI
	}
	return ""
}

// SamplingMessages returns the messages for sampling/createMessage requests
func (m *MCPMessage) SamplingMessages() []map[string]interface{} {
	if m.parsedSampling != nil {
		return m.parsedSampling.Messages
	}
	return nil
}

// SamplingSystemPrompt returns the system prompt for sampling/createMessage requests
func (m *MCPMessage) SamplingSystemPrompt() string {
	if m.parsedSampling != nil {
		return m.parsedSampling.SystemPrompt
	}
	return ""
}

// GetArgument returns a specific argument value
func (m *MCPMessage) GetArgument(key string) (interface{}, bool) {
	args := m.ToolArguments()
	if args == nil {
		return nil, false
	}
	val, ok := args[key]
	return val, ok
}

// GetStringArgument returns a string argument value
func (m *MCPMessage) GetStringArgument(key string) (string, bool) {
	val, ok := m.GetArgument(key)
	if !ok {
		return "", false
	}
	str, ok := val.(string)
	return str, ok
}

// Raw returns the original raw bytes
func (m *MCPMessage) Raw() []byte {
	return m.raw
}

// CreateErrorResponse creates a JSON-RPC error response
func (m *MCPMessage) CreateErrorResponse(code int, message string) []byte {
	response := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      m.ID,
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}
	data, _ := json.Marshal(response)
	return data
}

// ToInput converts the message to a format suitable for OPA evaluation
func (m *MCPMessage) ToInput() map[string]interface{} {
	input := map[string]interface{}{
		"method": m.Method,
	}

	switch m.Method {
	case "tools/call":
		input["tool"] = map[string]interface{}{
			"name":      m.ToolName(),
			"arguments": m.ToolArguments(),
		}
	case "prompts/get":
		input["prompt"] = map[string]interface{}{
			"name":      m.PromptName(),
			"arguments": m.PromptArguments(),
		}
	case "resources/read":
		input["resource"] = map[string]interface{}{
			"uri": m.ResourceURI(),
		}
	case "sampling/createMessage":
		input["sampling"] = map[string]interface{}{
			"messages":     m.SamplingMessages(),
			"systemPrompt": m.SamplingSystemPrompt(),
		}
	}

	// Include raw params for policy evaluation
	if len(m.Params) > 0 {
		var params interface{}
		if json.Unmarshal(m.Params, &params) == nil {
			input["params"] = params
		}
	}

	return input
}

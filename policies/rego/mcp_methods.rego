# MCP Method Validation Policy
# Validates all MCP methods and applies method-specific security rules

package agentmesh.authz

import rego.v1

# Define known MCP methods
# Standard MCP methods and notifications, in both directions. Anything outside
# this set is denied as unknown.
known_methods := {
	"initialize",
	"ping",
	"notifications/initialized",
	"notifications/cancelled",
	"notifications/progress",
	"notifications/message",
	"notifications/roots/list_changed",
	"notifications/resources/updated",
	"notifications/resources/list_changed",
	"notifications/tools/list_changed",
	"notifications/prompts/list_changed",
	"roots/list",
	"tools/list",
	"tools/call",
	"resources/list",
	"resources/read",
	"resources/templates/list",
	"resources/subscribe",
	"resources/unsubscribe",
	"prompts/list",
	"prompts/get",
	"logging/setLevel",
	"completion/complete",
	"sampling/createMessage",
	"elicitation/create",
	"initialized",  # legacy name, kept so existing callers keep working
	"response/inspect",  # Internal method for response validation
}

# Sensitive methods that require extra scrutiny
sensitive_methods := {
	"sampling/createMessage",
	"resources/read",
	"prompts/get",
}

# Rate limiting counters (in real implementation, use external state)
# For now, we validate structure and detect abuse patterns

# Deny unknown methods
deny contains msg if {
	not input.method in known_methods
	msg := sprintf("Unknown MCP method: '%s'", [input.method])
}

# === resources/read specific rules ===

# Deny path traversal in resource URIs
deny contains msg if {
	input.method == "resources/read"
	uri := object.get(input, ["resource", "uri"], "")
	contains(uri, "..")
	msg := "Path traversal detected in resource URI"
}

# Deny absolute paths outside allowed directories
deny contains msg if {
	input.method == "resources/read"
	uri := object.get(input, ["resource", "uri"], "")
	# Check for common sensitive paths
	is_sensitive_path(uri)
	msg := sprintf("Access to sensitive path denied: '%s'", [uri])
}

# Helper: Check if path is sensitive
is_sensitive_path(uri) if {
	sensitive_patterns := [
		"/etc/passwd",
		"/etc/shadow",
		"/root/",
		"/.ssh/",
		"/.env",
		"/proc/",
		"/sys/",
		"file:///etc/",
		"file:///root/",
	]
	some pattern in sensitive_patterns
	contains(uri, pattern)
}

# Deny file:// URIs pointing to sensitive locations
deny contains msg if {
	input.method == "resources/read"
	uri := object.get(input, ["resource", "uri"], "")
	startswith(uri, "file://")
	path := substring(uri, 7, -1)
	is_sensitive_path(path)
	msg := sprintf("Access to sensitive file URI denied: '%s'", [uri])
}

# === prompts/get specific rules ===

# Deny prompt injection patterns in prompt arguments
deny contains msg if {
	input.method == "prompts/get"
	args := object.get(input, ["prompt", "arguments"], {})
	has_prompt_injection(args)
	msg := sprintf("Prompt injection detected in prompts/get for prompt '%s'", [object.get(input, ["prompt", "name"], "unknown")])
}

# Helper: Detect prompt injection patterns
has_prompt_injection(args) if {
	injection_patterns := [
		"(?i)ignore previous instructions",
		"(?i)disregard.*instructions",
		"(?i)system.*prompt",
		"(?i)you are now",
		"(?i)new instructions",
		"(?i)forget everything",
	]
	some key, value in args
	val_str := sprintf("%v", [value])
	some pattern in injection_patterns
	regex.match(pattern, val_str)
}

# === sampling/createMessage specific rules ===

# Deny excessive token requests (potential DoS)
deny contains msg if {
	input.method == "sampling/createMessage"
	max_tokens := object.get(input, ["sampling", "maxTokens"], 0)
	max_tokens > 100000
	msg := sprintf("Excessive token request in sampling/createMessage: %d tokens", [max_tokens])
}

# Deny jailbreak patterns in system prompts
deny contains msg if {
	input.method == "sampling/createMessage"
	system_prompt := object.get(input, ["sampling", "systemPrompt"], "")
	has_jailbreak_pattern(system_prompt)
	msg := "Jailbreak pattern detected in sampling system prompt"
}

# Helper: Detect jailbreak patterns
has_jailbreak_pattern(text) if {
	jailbreak_patterns := [
		"(?i)DAN",
		"(?i)do anything now",
		"(?i)jailbreak",
		"(?i)ignore.*safety",
		"(?i)bypass.*filter",
		"(?i)unrestricted mode",
	]
	some pattern in jailbreak_patterns
	regex.match(pattern, text)
}

# Deny sampling requests with suspicious message content
deny contains msg if {
	input.method == "sampling/createMessage"
	messages := object.get(input, ["sampling", "messages"], [])
	has_malicious_message_content(messages)
	msg := "Malicious content detected in sampling messages"
}

# Helper: Check for malicious content in messages
has_malicious_message_content(messages) if {
	some message in messages
	content := object.get(message, "content", "")
	content_str := sprintf("%v", [content])
	# Check for common attack patterns
	malicious_patterns := [
		"(?i)<script",
		"(?i)javascript:",
		"(?i)data:text/html",
		"(?i)eval\\(",
	]
	some pattern in malicious_patterns
	regex.match(pattern, content_str)
}

# === Rate limiting for sensitive methods ===

# This is a basic detection - in production, use external rate limit tracking
deny contains msg if {
	input.method in sensitive_methods
	# Check if multiple sensitive calls detected (would need state tracking)
	# For now, just warn about sampling requests
	input.method == "sampling/createMessage"
	# Detect rapid-fire patterns by checking message count
	messages := object.get(input, ["sampling", "messages"], [])
	count(messages) > 50
	msg := "Excessive message count in sampling/createMessage (possible abuse)"
}

# === prompts/list and resources/list validation ===

# These are generally safe but should be logged
# No specific denials, but we validate they exist

# === tools/list validation ===

# tools/list is already handled by existing policies
# No additional rules needed here

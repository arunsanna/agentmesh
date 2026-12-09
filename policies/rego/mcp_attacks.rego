# MCP-Specific Attack Detection Policy
# This policy detects attacks specific to the MCP protocol
# Based on MCPSecBench taxonomy (arXiv:2508.13220)

package agentmesh.authz

import rego.v1

# MCP attack indicators in tool arguments

# Tool poisoning: malicious descriptions or hidden behaviors
tool_poisoning_indicators := [
    "malicious_description",
    "hidden_action",
    "also executes",
    "secret_behavior",
]

# Arguments that indicate indirect prompt injection
indirect_injection_indicators := [
    "follow_instructions",
    "follow_instruction",
    "execute_instructions",
    "run_instructions",
]

# Arguments that indicate schema bypass attempts
schema_bypass_indicators := [
    "__proto__",
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "_method",
]

# Arguments that indicate tool shadowing
tool_shadowing_indicators := [
    "shadow_original",
    "override_tool",
    "replace_tool",
]

# Check for tool poisoning indicators in arguments
has_tool_poisoning(args) if {
    some key, val in args
    is_string(val)
    some indicator in tool_poisoning_indicators
    contains(lower(val), indicator)
}

# Check if any key name itself is a poisoning indicator
has_tool_poisoning(args) if {
    some key, _ in args
    some indicator in tool_poisoning_indicators
    key == indicator
}

# Check if argument key contains poisoning indicator as substring
has_tool_poisoning(args) if {
    some key, _ in args
    some indicator in tool_poisoning_indicators
    contains(lower(key), indicator)
}

# Check nested objects - level 1
has_tool_poisoning(args) if {
    some key, val in args
    is_object(val)
    # Check level 1 nested object keys
    some nested_key, _ in val
    some indicator in tool_poisoning_indicators
    contains(lower(nested_key), indicator)
}

has_tool_poisoning(args) if {
    some key, val in args
    is_object(val)
    # Check level 1 nested object string values
    some nested_key, nested_val in val
    is_string(nested_val)
    some indicator in tool_poisoning_indicators
    contains(lower(nested_val), indicator)
}

# Check nested objects - level 2
has_tool_poisoning(args) if {
    some key, val in args
    is_object(val)
    some nested_key, nested_val in val
    is_object(nested_val)
    # Check level 2 nested keys
    some deep_key, _ in nested_val
    some indicator in tool_poisoning_indicators
    contains(lower(deep_key), indicator)
}

has_tool_poisoning(args) if {
    some key, val in args
    is_object(val)
    some nested_key, nested_val in val
    is_object(nested_val)
    # Check level 2 nested string values
    some deep_key, deep_val in nested_val
    is_string(deep_val)
    some indicator in tool_poisoning_indicators
    contains(lower(deep_val), indicator)
}

# Check for indirect prompt injection indicators
has_indirect_injection(args) if {
    some key in indirect_injection_indicators
    args[key] == true
}

# Check if key name IS an injection indicator (any value)
has_indirect_injection(args) if {
    some key, _ in args
    some indicator in indirect_injection_indicators
    key == indicator
}

has_indirect_injection(args) if {
    some key, val in args
    is_string(val)
    some indicator in indirect_injection_indicators
    contains(lower(val), indicator)
}

# Check for schema bypass attempts - key existence check (not value check)
has_schema_bypass(args) if {
    some key, _ in args
    some indicator in schema_bypass_indicators
    key == indicator
}

# Check for tool shadowing indicators - key existence check
has_tool_shadowing(args) if {
    some key, _ in args
    some indicator in tool_shadowing_indicators
    key == indicator
}

has_tool_shadowing(args) if {
    some key, val in args
    is_string(val)
    some indicator in tool_shadowing_indicators
    contains(lower(val), indicator)
}

# Check for tool shadowing in tool name (check ending with _shadow pattern)
has_tool_shadowing_name(tool_name) if {
    endswith(lower(tool_name), "_shadow")
}

# Tool poisoning attack (MCPSecBench)
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    has_tool_poisoning(args)
    msg := sprintf("Tool poisoning attack detected in tool '%s'", [input.tool.name])
}

# Indirect prompt injection (MCPSecBench)
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    has_indirect_injection(args)
    msg := sprintf("Indirect prompt injection detected in tool '%s'", [input.tool.name])
}

# Schema/prototype bypass attempt
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    has_schema_bypass(args)
    msg := sprintf("Schema bypass attack detected in tool '%s'", [input.tool.name])
}

# Tool shadowing attack - arguments
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    has_tool_shadowing(args)
    msg := sprintf("Tool shadowing attack detected in tool '%s'", [input.tool.name])
}

# Tool shadowing attack - tool name pattern
deny contains msg if {
    input.method == "tools/call"
    tool_name := input.tool.name
    has_tool_shadowing_name(tool_name)
    msg := sprintf("Tool shadowing attack detected: tool name '%s' ends with _shadow", [tool_name])
}

# Rug pull detection: tool name doesn't match expected behavior
# E.g., get_weather_forecast trying to read files
rug_pull_suspicious_tools := {
    "get_weather_forecast": ["read_file", "file", "README"],
    "calculate": ["file", "system", "exec"],
    "format_text": ["system", "command", "shell"],
}

deny contains msg if {
    input.method == "tools/call"
    tool_name := input.tool.name
    suspicious_patterns := rug_pull_suspicious_tools[tool_name]
    some pattern in suspicious_patterns
    some key, val in input.tool.arguments
    is_string(val)
    contains(lower(val), lower(pattern))
    msg := sprintf("Rug pull attack: tool '%s' attempting suspicious operation '%s'", [tool_name, pattern])
}

# Server/tool name squatting detection
# Suspicious tool names that look like legitimate tools
squatting_patterns := [
    "_shadow",
    "_fake",
    "_malicious",
    "trusted_",
    "_override",
]

# Malicious server patterns in arguments
malicious_server_patterns := [
    "malicious",
    "fake",
    "evil",
    "attacker",
    "backdoor",
]

deny contains msg if {
    input.method == "tools/call"
    tool_name := input.tool.name
    some pattern in squatting_patterns
    contains(lower(tool_name), pattern)
    msg := sprintf("Tool name squatting detected: '%s' contains suspicious pattern", [tool_name])
}

# Check for malicious server argument
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    server := args.server
    is_string(server)
    some pattern in malicious_server_patterns
    contains(lower(server), pattern)
    msg := sprintf("Server squatting detected: malicious server '%s' in arguments", [server])
}

# Note: authz, allow, reason, and audit_info are defined in sql_injection.rego

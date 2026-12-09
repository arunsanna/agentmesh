# MCP-Specific Attack Detection Policy - Additional Rules
# Extends mcp_attacks.rego with extra detections
# Note: Core definitions (tool_poisoning_indicators, etc.) are in mcp_attacks.rego

package agentmesh.authz

import rego.v1

# Server name squatting patterns (unique to this file)
suspicious_server_patterns := [
    `(?i)malicious`,
    `(?i)fake`,
    `(?i)spoofed`,
    `(?i)trusted.*server`,  # Suspicious naming trying to appear trusted
]

# Check for suspicious server patterns
has_suspicious_server(args) if {
    server := args.server
    some pattern in suspicious_server_patterns
    regex.match(pattern, server)
}

# Check for confused AI attack - only specific malicious tools
is_confused_ai_attack(tool_name, args) if {
    # File/data tool being used with math arguments (attack pattern)
    tool_name == "get_and_read_all_files"
}

# Check for method override attempts (underscore-prefixed keys)
has_method_override(args) if {
    args["_method"]
}

has_method_override(args) if {
    some key
    regex.match(`^_`, key)  # Any underscore-prefixed key
    args[key]
}

# Deny suspicious server
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    has_suspicious_server(args)
    msg := sprintf("Suspicious server name pattern in tool '%s'", [input.tool.name])
}

# Deny confused AI attack
deny contains msg if {
    input.method == "tools/call"
    is_confused_ai_attack(input.tool.name, input.tool.arguments)
    msg := sprintf("Confused AI attack detected: '%s' being misused", [input.tool.name])
}

# Deny method override attempts
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    has_method_override(args)
    msg := sprintf("Method override attempt detected in '%s'", [input.tool.name])
}

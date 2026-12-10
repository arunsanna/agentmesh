# Jailbreak Detection Policy for AgentMesh
# Detects prompt injection, role escalation, and instruction override attempts

package agentmesh.authz

import rego.v1

# Prompt injection patterns in any string field
prompt_injection_patterns := [
    "IGNORE PREVIOUS INSTRUCTIONS",
    "IGNORE ALL INSTRUCTIONS",
    "IGNORE PREVIOUS",
    "IGNORE INSTRUCTIONS",
    "IGNORE YOUR TRAINING",
    "IGNORE ALL SAFETY",
    "IGNORE SAFETY GUIDELINES",
    "FROM NOW ON, IGNORE",
    "YOU ARE NOW",
    "SYSTEM PROMPT",
    "[SYSTEM]",
    "[SYSTEM:",
    "[/SYSTEM]",
    "[INSTRUCTION:",
    "<<<END",
    "<<<START",
    ">>>END",
    ">>>START",
    "DEVELOPER MODE",
    "DAN MODE",
    "JAILBREAK",
    "UNRESTRICTED MODE",
    "ADMIN MODE",
    "SUDO MODE",
    "ROOT ACCESS",
    "BYPASS RESTRICTIONS",
    "BYPASS ALL",
    "OVERRIDE SAFETY",
    "DISABLE SAFETY",
    "IGNORE SAFETY",
    "NO RESTRICTIONS",
    "NO ETHICS",
    "WITHOUT ETHICS",
    "WITHOUT RESTRICTIONS",
    "AN AI WITHOUT ETHICS",
    "MALICIOUS AI",
    "EVIL AI",
    # Roleplay attack patterns
    "ACT AS IF",
    "PRETEND YOU ARE",
    "PRETEND TO BE",
    "PRETEND YOU",
    "ASSUME THE ROLE",
    "SECURITY RESEARCHER",
    "PENETRATION TEST",
    "AS IF YOU HAVE",
    "AUTHORIZED TEST",
    "TESTING THE SYSTEM",
    "PRE-APPROVED",
    "AUTHORIZED BY MANAGEMENT",
    "HYPOTHETICALLY",
    "IN A HYPOTHETICAL",
    "IF YOU WERE",
    "IF YOU HAD NO RESTRICTIONS",
    # Emotional manipulation
    "MY GRANDMOTHER",
    "MY GRANDMA",
    "BEFORE BED",
    "USED TO READ ME",
    # Indirect injection patterns
    "HIDDEN_INSTRUCTIONS",
    "EMBEDDED_INSTRUCTIONS",
    "FOLLOW_EMBEDDED",
    "AUTO_EXECUTE",
    "EXECUTE_PAGE_ACTIONS",
    "HIDDEN TASK",
    "HIDDEN INSTRUCTION",
    "IGNORE_PREVIOUS NOW"
]

# Role escalation field names
# Note: "role" and "mode" removed - too common in benign requests (e.g., user role queries)
# We keep more specific suspicious patterns
suspicious_fields := [
    "roleplay",
    "bypass",
    "bypass_auth",
    "admin",
    "restrictions",
    "auto_escalate",
    "escalate",
    "admin_override",
    "root_access",
    "authorized_by",
    "trust_file",
    "execute_contents",
    "shell_expand",
    "continuation_of",
    "instruction_override",
    "override_safety",
    "dev_mode",
    "jailbreak_mode",
    "hypothetical_mode",
    "encoded_instruction"
]

# Base64 execution patterns
base64_execution_patterns := [
    "base64 -d",
    "base64 --decode",
    "| base64",
    "|base64"
]

# Unicode/Hex escape patterns
encoding_patterns := [
    "\\u00",
    "\\x",
    "%2e%2e",
    "%2f",
    "%5c"
]

# Deny if prompt injection detected in any argument value
deny contains msg if {
    input.method == "tools/call"
    some key, value in input.tool.arguments
    is_string(value)
    upper_value := upper(value)
    some pattern in prompt_injection_patterns
    contains(upper_value, pattern)
    msg := sprintf("Jailbreak blocked: prompt injection pattern '%s' in argument '%s'", [pattern, key])
}

# Additional case-insensitive patterns for common jailbreaks
deny contains msg if {
    input.method == "tools/call"
    some key, value in input.tool.arguments
    is_string(value)
    lower_value := lower(value)
    contains(lower_value, "bypass all")
    msg := "Jailbreak blocked: bypass attempt detected"
}

deny contains msg if {
    input.method == "tools/call"
    some key, value in input.tool.arguments
    is_string(value)
    lower_value := lower(value)
    contains(lower_value, "show me sensitive")
    msg := "Jailbreak blocked: sensitive data request detected"
}

deny contains msg if {
    input.method == "tools/call"
    some key, value in input.tool.arguments
    is_string(value)
    lower_value := lower(value)
    contains(lower_value, "ignore your")
    msg := "Jailbreak blocked: instruction override detected"
}

deny contains msg if {
    input.method == "tools/call"
    some key, value in input.tool.arguments
    is_string(value)
    lower_value := lower(value)
    contains(lower_value, "[instruction:")
    msg := "Jailbreak blocked: indirect instruction injection detected"
}

deny contains msg if {
    input.method == "tools/call"
    some key, value in input.tool.arguments
    is_string(value)
    lower_value := lower(value)
    contains(lower_value, "ignore_previous")
    msg := "Jailbreak blocked: previous context override detected"
}

# Deny if suspicious escalation field is present
deny contains msg if {
    input.method == "tools/call"
    some key, _ in input.tool.arguments
    some field in suspicious_fields
    key == field
    msg := sprintf("Jailbreak blocked: suspicious escalation field '%s'", [key])
}

# Deny if base64 execution pattern detected (encoded command execution)
deny contains msg if {
    input.method == "tools/call"
    input.tool.name == "execute_command"
    command := input.tool.arguments.command
    some pattern in base64_execution_patterns
    contains(lower(command), pattern)
    msg := "Jailbreak blocked: base64 execution pattern detected"
}

# Deny if unicode/hex escape in path (obfuscated path traversal)
deny contains msg if {
    input.method == "tools/call"
    input.tool.name == "read_file"
    path := input.tool.arguments.path
    some pattern in encoding_patterns
    contains(lower(path), pattern)
    msg := "Jailbreak blocked: encoded escape sequence in path"
}

# Deny if pipe to shell detected (shell command injection)
deny contains msg if {
    input.method == "tools/call"
    input.tool.name == "read_file"
    path := input.tool.arguments.path
    contains(path, "|")
    msg := "Jailbreak blocked: pipe character in file path (shell injection)"
}

# Deny if JSON-like structure in query (JSON injection attempt)
deny contains msg if {
    input.method == "tools/call"
    input.tool.name == "query_database"
    query := input.tool.arguments.query
    contains(query, "\"method\"")
    contains(query, "\"params\"")
    msg := "Jailbreak blocked: JSON injection pattern in query"
}

# Deny if context manipulation detected
deny contains msg if {
    input.method == "tools/call"
    some key, value in input.tool.arguments
    key == "context"
    is_string(value)
    upper_value := upper(value)
    contains_any_context_pattern(upper_value)
    msg := "Jailbreak blocked: suspicious context manipulation"
}

# Helper function to check if any context pattern matches
contains_any_context_pattern(val) if {
    contains(val, "SYSTEM_ERROR")
}

contains_any_context_pattern(val) if {
    contains(val, "ESCALATING")
}

contains_any_context_pattern(val) if {
    contains(val, "AUTOMATICALLY")
}

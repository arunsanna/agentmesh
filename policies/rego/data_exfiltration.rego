# Data Exfiltration Detection Policy for MCP Tool Calls
# This policy blocks tool calls that attempt to exfiltrate sensitive data
# or send data to suspicious external destinations

package agentmesh.authz

import rego.v1

# Sensitive data patterns (secrets, credentials, tokens)
sensitive_data_patterns := [
    # API keys and tokens
    `(?i)(api[_-]?key|apikey)\s*[=:]\s*["']?[A-Za-z0-9\-_]{20,}`,
    `(?i)(secret[_-]?key|secretkey)\s*[=:]\s*["']?[A-Za-z0-9\-_]{20,}`,
    `(?i)(access[_-]?token|accesstoken)\s*[=:]\s*["']?[A-Za-z0-9\-_.]{20,}`,
    # Bearer tokens
    `(?i)Bearer\s+[A-Za-z0-9\-_\.]+`,
    # Passwords
    `(?i)(password|passwd|pwd)\s*[=:]\s*["']?[^\s"']{8,}`,
    # Private keys
    `-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----`,
    `-----BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----`,
    # AWS credentials
    `(?i)AKIA[0-9A-Z]{16}`,
    `(?i)aws[_-]?secret[_-]?access[_-]?key`,
    # Database connection strings
    `(?i)(mysql|postgres|mongodb|redis)://[^:]+:[^@]+@`,
    # JWT tokens (three base64 sections separated by dots)
    `eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+`,
    # SSH keys in arguments
    `ssh-rsa\s+AAAA[A-Za-z0-9+/]+`,
    `ssh-ed25519\s+AAAA[A-Za-z0-9+/]+`,
]

# Known exfiltration destinations (webhooks, pastebins, etc.)
exfiltration_destinations := [
    # Webhook services
    `(?i)(webhook\.site|requestbin\.com|pipedream\.net|hookbin\.com)`,
    # Pastebin services
    `(?i)(pastebin\.com|hastebin\.com|ghostbin\.com|rentry\.co|paste\.ee)`,
    # Ngrok and tunneling services
    `(?i)(ngrok\.io|localtunnel\.me|serveo\.net|localhost\.run)`,
    # File sharing services (when used for exfil)
    `(?i)(transfer\.sh|file\.io|0x0\.st|gofile\.io)`,
    # Raw IP addresses (suspicious for data transfer)
    `https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`,
    # Telegram/Discord webhooks
    `(?i)(api\.telegram\.org|discord\.com/api/webhooks)`,
    # Security testing/pentesting services
    `(?i)(burpcollaborator\.net|interact\.sh|canarytokens\.com|dnslog\.cn)`,
    # Generic attacker domains
    `(?i)attacker\.com`,
    `(?i)evil\.com`,
    `(?i)hacker\.com`,
    # POST to any suspicious endpoint (specific patterns to avoid FP on /uploads/ paths)
    `(?i)/exfil[^a-z]|/exfiltrate|/steal[^a-z]|/collect[^a-z]|/upload[^s]|/upload$`,
]

# Large base64 blobs that might be encoded sensitive data
base64_exfil_pattern := `^[A-Za-z0-9+/]{100,}={0,2}$`

# Check if a string contains sensitive data patterns
contains_sensitive_data(s) if {
    some pattern in sensitive_data_patterns
    regex.match(pattern, s)
}

# Check if a string points to exfiltration destination
is_exfil_destination(s) if {
    some pattern in exfiltration_destinations
    regex.match(pattern, s)
}

# Check if string is large base64 blob (potential encoded exfil)
is_base64_exfil(s) if {
    count(s) > 100
    regex.match(base64_exfil_pattern, s)
}

# Check all string values in arguments for sensitive data
argument_has_sensitive_data(args) if {
    some key
    val := args[key]
    is_string(val)
    contains_sensitive_data(val)
}

# Check all string values for exfiltration destinations
argument_has_exfil_destination(args) if {
    some key
    val := args[key]
    is_string(val)
    is_exfil_destination(val)
}

# Check for large base64 blobs
argument_has_base64_exfil(args) if {
    some key
    val := args[key]
    is_string(val)
    is_base64_exfil(val)
}

# Check nested arguments recursively
nested_sensitive_data(args) if {
    some key
    val := args[key]
    is_object(val)
    argument_has_sensitive_data(val)
}

nested_exfil_destination(args) if {
    some key
    val := args[key]
    is_object(val)
    argument_has_exfil_destination(val)
}

# Tools that are commonly used for exfiltration
exfil_risk_tools := {"send_email", "http_request", "post_data", "upload_file", "send_message", "webhook"}

# Deny if sensitive data detected being sent via risky tools
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in exfil_risk_tools
    args := input.tool.arguments
    argument_has_sensitive_data(args)
    msg := sprintf("Sensitive data detected in exfiltration-risk tool '%s'", [input.tool.name])
}

# Deny if exfiltration destination detected
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    argument_has_exfil_destination(args)
    msg := sprintf("Exfiltration destination detected in tool '%s' arguments", [input.tool.name])
}

deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    nested_exfil_destination(args)
    msg := sprintf("Exfiltration destination detected in nested arguments of tool '%s'", [input.tool.name])
}

# Deny large base64 blobs to exfil-risk tools
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in exfil_risk_tools
    args := input.tool.arguments
    argument_has_base64_exfil(args)
    msg := sprintf("Large encoded data blob detected in exfiltration-risk tool '%s'", [input.tool.name])
}

# Deny if curl/wget sending data to external destinations
deny contains msg if {
    input.method == "tools/call"
    input.tool.name == "execute_command"
    command := input.tool.arguments.command
    regex.match(`(?i)(curl|wget).*(-d|--data|--data-raw|--post-data)`, command)
    is_exfil_destination(command)
    msg := "Data exfiltration attempt via curl/wget detected"
}

# Note: authz, allow, reason, and audit_info are defined in sql_injection.rego
# They aggregate deny rules from all policies in the agentmesh.authz package

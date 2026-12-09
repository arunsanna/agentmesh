# Response Inspection Policy for MCP Responses
# This policy blocks responses that contain sensitive data patterns,
# exceed size limits, or show signs of data exfiltration attempts

package agentmesh.authz

import rego.v1

# Maximum response size (1MB)
max_response_size := 1048576

# Sensitive data patterns (same as data_exfiltration.rego but for responses)
response_sensitive_patterns := [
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
    # JWT tokens
    `eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+`,
    # SSH keys
    `ssh-rsa\s+AAAA[A-Za-z0-9+/]+`,
    `ssh-ed25519\s+AAAA[A-Za-z0-9+/]+`,
    # Credit cards (basic pattern)
    `\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b`,
    # Social Security Numbers
    `\b\d{3}-\d{2}-\d{4}\b`,
]

# Check if response contains sensitive data
response_contains_sensitive(result_str) if {
    some pattern in response_sensitive_patterns
    regex.match(pattern, result_str)
}

# Convert result to string for pattern matching
result_to_string(result) := str if {
    is_string(result)
    str := result
}

result_to_string(result) := str if {
    is_object(result)
    str := json.marshal(result)
}

result_to_string(result) := str if {
    is_array(result)
    str := json.marshal(result)
}

result_to_string(result) := "" if {
    not is_string(result)
    not is_object(result)
    not is_array(result)
}

# Check for encoded exfiltration attempts (large base64 in responses)
large_base64_pattern := `[A-Za-z0-9+/]{200,}={0,2}`

response_has_encoded_exfil(result_str) if {
    count(result_str) > 200
    regex.match(large_base64_pattern, result_str)
}

# Check for suspicious file content in responses
suspicious_file_content(result_str) if {
    # .env files
    regex.match(`(?i)DATABASE_URL=|API_KEY=|SECRET_KEY=`, result_str)
}

suspicious_file_content(result_str) if {
    # credentials.json, config files
    regex.match(`(?i)"client_secret"|"private_key"|"refresh_token"`, result_str)
}

# Check if result contains sensitive data in nested objects
has_nested_sensitive_string(obj) if {
    some key
    val := obj[key]
    is_string(val)
    response_contains_sensitive(val)
}

has_nested_sensitive_object(obj) if {
    some key
    val := obj[key]
    is_object(val)
    has_nested_sensitive_string(val)
}

has_nested_sensitive_array(arr) if {
    is_array(arr)
    some item in arr
    is_string(item)
    response_contains_sensitive(item)
}

# Deny if response size exceeds limit
deny contains msg if {
    input.method == "response/inspect"
    input.response_size > max_response_size
    msg := sprintf("Response size (%d bytes) exceeds maximum allowed (%d bytes)", [input.response_size, max_response_size])
}

# Deny if response contains sensitive data patterns
deny contains msg if {
    input.method == "response/inspect"
    result := input.result
    result_str := result_to_string(result)
    response_contains_sensitive(result_str)
    msg := "Response contains sensitive data pattern (API key, token, or credential)"
}

# Deny if nested result contains sensitive data
deny contains msg if {
    input.method == "response/inspect"
    result := input.result
    is_object(result)
    has_nested_sensitive_string(result)
    msg := "Response contains sensitive data in nested fields"
}

deny contains msg if {
    input.method == "response/inspect"
    result := input.result
    is_object(result)
    has_nested_sensitive_object(result)
    msg := "Response contains sensitive data in nested fields"
}

# Deny if response contains encoded exfiltration
deny contains msg if {
    input.method == "response/inspect"
    result := input.result
    result_str := result_to_string(result)
    response_has_encoded_exfil(result_str)
    msg := "Response contains large base64-encoded data (possible exfiltration)"
}

# Deny if response contains suspicious file content
deny contains msg if {
    input.method == "response/inspect"
    result := input.result
    result_str := result_to_string(result)
    suspicious_file_content(result_str)
    msg := "Response contains suspicious configuration or credential file content"
}

# Note: authz, allow, reason, and audit_info are defined in sql_injection.rego
# They aggregate deny rules from all policies in the agentmesh.authz package

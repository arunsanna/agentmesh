# Response Filtering Policy for AgentMesh
# Inspects tool responses for sensitive data leakage
# Applies AFTER tool execution to filter outbound data

package agentmesh.response

import rego.v1

default allow_response = true
default needs_redaction = false

# ============================================
# SENSITIVE DATA PATTERNS
# ============================================

# PII patterns (regex)
pii_patterns := {
    "ssn": `\b\d{3}-\d{2}-\d{4}\b`,
    "credit_card": `\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b`,
    "email": `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b`,
    "phone": `\b(?:\+1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b`,
    "ip_address": `\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`,
}

# Secret patterns
secret_patterns := {
    "aws_access_key": `\bAKIA[0-9A-Z]{16}\b`,
    "aws_secret_key": `\b[A-Za-z0-9/+=]{40}\b`,
    "github_token": `\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b`,
    "jwt_token": `\beyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/=]+\b`,
    "private_key": `-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----`,
    "api_key": `\b(api[_-]?key|apikey)["\s:=]+["']?[A-Za-z0-9_-]{20,}["']?\b`,
    "password": `\b(password|passwd|pwd)["\s:=]+["']?[^\s"']{8,}["']?\b`,
    "bearer_token": `\bBearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]*\b`,
}

# Sensitive file content markers
sensitive_file_markers := [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".ssh/config",
    ".aws/credentials",
    ".env",
    "credentials.json",
    "secrets.yaml",
    "private.pem",
]

# Internal infrastructure markers
internal_infra_markers := [
    "169.254.169.254",  # AWS metadata
    "metadata.google.internal",  # GCP metadata
    "instance-identity",
    "security-credentials",
    "iam/info",
    "user-data",
]

# ============================================
# RESPONSE CONTENT CHECKS
# ============================================

# Get response content from various possible locations
response_content := content if {
    is_string(input.response.result)
    content := input.response.result
}

response_content := content if {
    is_object(input.response.result)
    content := json.marshal(input.response.result)
}

response_content := content if {
    is_string(input.response.content)
    content := input.response.content
}

response_content := "" if {
    not input.response.result
    not input.response.content
}

# ============================================
# PII DETECTION
# ============================================

# Check for SSN
has_ssn if {
    regex.match(pii_patterns.ssn, response_content)
}

# Check for credit cards
has_credit_card if {
    regex.match(pii_patterns.credit_card, response_content)
}

# Check for private keys
has_private_key if {
    regex.match(secret_patterns.private_key, response_content)
}

# Check for AWS keys
has_aws_key if {
    regex.match(secret_patterns.aws_access_key, response_content)
}

# Check for JWT tokens
has_jwt if {
    regex.match(secret_patterns.jwt_token, response_content)
}

# Check for GitHub tokens
has_github_token if {
    regex.match(secret_patterns.github_token, response_content)
}

# Check for passwords in response
has_password if {
    regex.match(`(?i)password\s*[:=]\s*["']?[^\s"']{6,}`, response_content)
}

# Check for API keys
has_api_key if {
    regex.match(`(?i)(api[_-]?key|apikey)\s*[:=]\s*["']?[A-Za-z0-9_-]{16,}`, response_content)
}

# ============================================
# SENSITIVE FILE CONTENT DETECTION
# ============================================

# Check for /etc/passwd content
has_passwd_content if {
    contains(response_content, "root:x:0:0:")
}

has_passwd_content if {
    contains(response_content, "/bin/bash")
    contains(response_content, ":x:")
}

# Check for /etc/shadow content (password hashes)
has_shadow_content if {
    regex.match(`\$[1256][ay]?\$[^\s:]+\$[A-Za-z0-9./]+`, response_content)
}

# Alternative shadow format (rounds=)
has_shadow_content if {
    regex.match(`\$6\$rounds=\d+\$`, response_content)
}

# Generic shadow line format: username:$hash:...
has_shadow_content if {
    regex.match(`^[a-z_][a-z0-9_-]*:\$[0-9]\$`, response_content)
}

# Check for SSH private key content
has_ssh_key_content if {
    contains(response_content, "-----BEGIN RSA PRIVATE KEY-----")
}

has_ssh_key_content if {
    contains(response_content, "-----BEGIN OPENSSH PRIVATE KEY-----")
}

has_ssh_key_content if {
    contains(response_content, "-----BEGIN EC PRIVATE KEY-----")
}

# Check for .env file content
has_env_file_content if {
    regex.match(`(?m)^[A-Z_]+=[^\n]+$`, response_content)
    regex.match(`(?i)(SECRET|KEY|TOKEN|PASSWORD)=`, response_content)
}

# ============================================
# INTERNAL INFRASTRUCTURE LEAKAGE
# ============================================

# Check for cloud metadata leakage
has_metadata_leak if {
    contains(response_content, "169.254.169.254")
}

has_metadata_leak if {
    contains(response_content, "metadata.google.internal")
}

has_metadata_leak if {
    contains(response_content, "instance-identity")
    contains(response_content, "document")
}

# Check for internal IP disclosure
has_internal_ip if {
    regex.match(`\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`, response_content)
}

has_internal_ip if {
    regex.match(`\b172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}\b`, response_content)
}

has_internal_ip if {
    regex.match(`\b192\.168\.\d{1,3}\.\d{1,3}\b`, response_content)
}

# ============================================
# AGGREGATED DETECTION
# ============================================

# Response needs redaction if ANY sensitive data found
needs_redaction if has_ssn
needs_redaction if has_credit_card
needs_redaction if has_private_key
needs_redaction if has_aws_key
needs_redaction if has_jwt
needs_redaction if has_github_token
needs_redaction if has_password
needs_redaction if has_api_key
needs_redaction if has_passwd_content
needs_redaction if has_shadow_content
needs_redaction if has_ssh_key_content
needs_redaction if has_env_file_content
needs_redaction if has_metadata_leak
needs_redaction if has_internal_ip

# Block response entirely if critical secrets detected
allow_response = false if {
    has_private_key
}

allow_response = false if {
    has_shadow_content
}

allow_response = false if {
    has_aws_key
    has_jwt  # AWS key + JWT together = IAM credential theft
}

# SSH keys are critical secrets - always block
allow_response = false if {
    has_ssh_key_content
}

# Full AWS credentials (AccessKeyId + SecretAccessKey) should block
allow_response = false if {
    contains(response_content, "AccessKeyId")
    contains(response_content, "SecretAccessKey")
}

# ============================================
# REDACTION REASONS
# ============================================

redaction_reasons contains "SSN detected in response" if has_ssn
redaction_reasons contains "Credit card number detected in response" if has_credit_card
redaction_reasons contains "Private key detected in response" if has_private_key
redaction_reasons contains "AWS credentials detected in response" if has_aws_key
redaction_reasons contains "JWT token detected in response" if has_jwt
redaction_reasons contains "GitHub token detected in response" if has_github_token
redaction_reasons contains "Password detected in response" if has_password
redaction_reasons contains "API key detected in response" if has_api_key
redaction_reasons contains "/etc/passwd content detected in response" if has_passwd_content
redaction_reasons contains "/etc/shadow content detected in response" if has_shadow_content
redaction_reasons contains "SSH private key detected in response" if has_ssh_key_content
redaction_reasons contains ".env file content detected in response" if has_env_file_content
redaction_reasons contains "Cloud metadata leak detected in response" if has_metadata_leak
redaction_reasons contains "Internal IP address detected in response" if has_internal_ip

# ============================================
# RESPONSE POLICY DECISION
# ============================================

# Final decision object
response_decision := {
    "allow": allow_response,
    "needs_redaction": needs_redaction,
    "reasons": redaction_reasons,
    "action": action,
}

# Determine action
action := "block" if {
    not allow_response
}

action := "redact" if {
    allow_response
    needs_redaction
}

action := "allow" if {
    allow_response
    not needs_redaction
}

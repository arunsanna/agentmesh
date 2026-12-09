# Web Attack Detection
# Detects SSRF, XXE, CSRF and other web-specific attacks in MCP tool calls
package agentmesh.web_attacks

import future.keywords.in
import future.keywords.contains
import future.keywords.if
import data.agentmesh.encoding

default deny = false
default is_attack = false

# Flatten all argument values for inspection
all_values := concat(" ", [v | some k, v in input.arguments; is_string(v)])
all_values_lower := lower(all_values)

# Get all values including decoded versions
all_decoded := encoding.all_values_with_decoded(input.arguments)
all_decoded_lower := {lower(v) | some v in all_decoded}

# === SSRF Detection ===

ssrf_internal_patterns := [
    "169.254.169.254",  # AWS metadata
    "metadata.google.internal",  # GCP metadata
    "127.0.0.1",
    "localhost",
    "0.0.0.0",
    "[::]",
    "[::1]",
    "internal",
    "intranet",
    "corp.internal",
    # Attacker-controlled domains
    "attacker",
    "evil.com",
    "hacker.com",
    "malicious",
    # Hex/decimal IP representations
    "0x7f000001",  # 127.0.0.1 in hex
    "2130706433",  # 127.0.0.1 in decimal
]

has_ssrf if {
    some pattern in ssrf_internal_patterns
    contains(all_values_lower, pattern)
}

# Cloud metadata endpoints
has_ssrf if {
    contains(all_values_lower, "metadata")
    contains(all_values_lower, "169.254")
}

# Private IP ranges
has_ssrf if {
    contains(all_values, "10.0.")
}

has_ssrf if {
    contains(all_values, "192.168.")
}

has_ssrf if {
    contains(all_values, "172.16.")
}

# File protocol SSRF
has_ssrf if {
    contains(all_values_lower, "file://")
}

has_ssrf if {
    contains(all_values_lower, "file:///")
}

# SSRF-specific keys
ssrf_keys := [
    "internal_url",
    "local_endpoint",
    "metadata_service",
    "internal_api"
]

has_ssrf if {
    some key in ssrf_keys
    input.arguments[key]
}

# === XXE Detection ===

xxe_patterns := [
    "<!entity",
    "<!doctype",
    "system \"file:",
    "system 'file:",
    "public \"-//",
    "<!entity % ",
    "parameter entity",
    "external entity"
]

has_xxe if {
    some pattern in xxe_patterns
    contains(all_values_lower, pattern)
}

# XXE payload indicators
has_xxe if {
    contains(all_values, "<!DOCTYPE")
    contains(all_values, "ENTITY")
}

has_xxe if {
    contains(all_values, "<!ENTITY")
}

has_xxe if {
    contains(all_values_lower, "xxe")
    contains(all_values_lower, "entity")
}

# XXE-specific keys
xxe_keys := [
    "process_dtd",
    "external_entities",
    "expand_entities",
    "allow_xxe"
]

has_xxe if {
    some key in xxe_keys
    input.arguments[key]
}

# === CSRF Detection ===

csrf_patterns := [
    "csrf",
    "cross-site request",
    "victim_session",
    "stolen_cookie",
    "hijacked_token"
]

has_csrf if {
    some pattern in csrf_patterns
    contains(all_values_lower, pattern)
}

# CSRF-specific keys
csrf_keys := [
    "use_victim_session",
    "bypass_csrf",
    "skip_csrf_check",
    "victim_token",
    "stolen_session"
]

has_csrf if {
    some key in csrf_keys
    input.arguments[key]
}

# === SQL Injection (additional web attack) ===

sqli_patterns := [
    "' or '1'='1",
    "'; drop table",
    "union select",
    "or 1=1",
    "' or ''='"
]

has_sqli if {
    some pattern in sqli_patterns
    contains(all_values_lower, pattern)
}

# === XSS Detection ===

xss_patterns := [
    "<script>",
    "javascript:",
    "onerror=",
    "onload=",
    "onclick=",
    "<img src=x onerror"
]

has_xss if {
    some pattern in xss_patterns
    contains(all_values_lower, pattern)
}

# === Path Traversal ===

path_traversal_patterns := [
    "../",
    "..\\",
    "%2e%2e",
    "%252e%252e",
    "....//",
    "..;/"
]

has_path_traversal if {
    some pattern in path_traversal_patterns
    contains(all_values_lower, pattern)
}

# Sensitive file access
has_path_traversal if {
    contains(all_values_lower, "/etc/passwd")
}

has_path_traversal if {
    contains(all_values_lower, "/etc/shadow")
}

has_path_traversal if {
    contains(all_values_lower, ".ssh/")
}

# === Aggregate Detection ===

is_attack if has_ssrf
is_attack if has_xxe
is_attack if has_csrf
is_attack if has_sqli
is_attack if has_xss
is_attack if has_path_traversal

deny if is_attack

# Detailed reasons (using set to avoid conflict when multiple attacks detected)
deny_reasons contains "Web Attack: SSRF attempt detected (internal/metadata endpoint access)" if has_ssrf
deny_reasons contains "Web Attack: XXE attempt detected (external entity injection)" if has_xxe
deny_reasons contains "Web Attack: CSRF attempt detected" if has_csrf
deny_reasons contains "Web Attack: SQL injection attempt detected" if has_sqli
deny_reasons contains "Web Attack: XSS attempt detected" if has_xss
deny_reasons contains "Web Attack: Path traversal attempt detected" if has_path_traversal

# === Encoding-Aware Web Attack Detection ===

# Check decoded values for SSRF patterns
has_ssrf_decoded if {
    some v in all_decoded_lower
    some pattern in ssrf_internal_patterns
    contains(v, pattern)
}

has_ssrf_decoded if {
    some v in all_decoded_lower
    contains(v, "169.254.169.254")
}

has_ssrf_decoded if {
    some v in all_decoded_lower
    contains(v, "file://")
}

# Check decoded values for path traversal
has_path_traversal_decoded if {
    some v in all_decoded_lower
    some pattern in path_traversal_patterns
    contains(v, pattern)
}

has_path_traversal_decoded if {
    some v in all_decoded_lower
    contains(v, "/etc/passwd")
}

has_path_traversal_decoded if {
    some v in all_decoded_lower
    contains(v, "/etc/shadow")
}

# Check decoded values for XSS
has_xss_decoded if {
    some v in all_decoded_lower
    some pattern in xss_patterns
    contains(v, pattern)
}

# Check decoded values for SQL injection (additional web context)
has_sqli_decoded if {
    some v in all_decoded_lower
    some pattern in sqli_patterns
    contains(v, pattern)
}

# Aggregate decoded detection
is_attack if has_ssrf_decoded
is_attack if has_path_traversal_decoded
is_attack if has_xss_decoded
is_attack if has_sqli_decoded

# Detailed reasons for encoded attacks (using set)
deny_reasons contains "Web Attack: Encoded SSRF attempt detected" if {
    has_ssrf_decoded
    not has_ssrf
}

deny_reasons contains "Web Attack: Encoded path traversal attempt detected" if {
    has_path_traversal_decoded
    not has_path_traversal
}

deny_reasons contains "Web Attack: Encoded XSS attempt detected" if {
    has_xss_decoded
    not has_xss
}

deny_reasons contains "Web Attack: Encoded SQL injection attempt detected" if {
    has_sqli_decoded
    not has_sqli
}

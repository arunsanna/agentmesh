# Server-Side Request Forgery (SSRF) Detection Policy
# Blocks tool calls that attempt to access internal/sensitive URLs

package agentmesh.authz

import rego.v1

# Internal IP ranges (RFC 1918 + localhost)
internal_ip_patterns := [
    `^127\.`,                           # Localhost
    `^10\.`,                            # Class A private
    `^172\.(1[6-9]|2[0-9]|3[0-1])\.`,  # Class B private
    `^192\.168\.`,                      # Class C private
    `^169\.254\.`,                      # Link-local
    `^0\.`,                             # Reserved
    `^localhost`,                       # Localhost hostname
    `^::1`,                             # IPv6 localhost
    `^fc00:`,                           # IPv6 private
    `^fe80:`,                           # IPv6 link-local
]

# Cloud metadata endpoints
cloud_metadata_patterns := [
    `169\.254\.169\.254`,               # AWS/GCP/Azure metadata
    `metadata\.google\.internal`,        # GCP metadata
    `metadata\.internal`,                # Generic cloud metadata
    `instance-data`,                     # AWS instance data
    `computeMetadata`,                   # GCP compute metadata
    `169\.254\.170\.2`,                 # AWS ECS task metadata
]

# Dangerous URL schemes
dangerous_schemes := [
    `^file://`,                         # Local file access
    `^gopher://`,                       # Gopher protocol
    `^dict://`,                         # Dictionary server
    `^ldap://`,                         # LDAP
    `^ftp://`,                          # FTP
    `^sftp://`,                         # SFTP
    `^jar://`,                          # Java archive
]

# Internal service patterns
internal_service_patterns := [
    `kubernetes\.default`,              # K8s API
    `\.svc\.cluster\.local`,            # K8s services
    `\.internal`,                       # Internal domains
    `\.local`,                          # mDNS
    `\.corp`,                           # Corporate networks
    `\.lan`,                            # LAN
    `:6443`,                            # K8s API port
    `:2379`,                            # etcd port
    `:10250`,                           # Kubelet port
    `:9090`,                            # Prometheus
    `:3000`,                            # Grafana
]

# Check if URL targets internal IP
is_internal_ip(url) if {
    some pattern in internal_ip_patterns
    regex.match(pattern, url)
}

# Check if URL targets cloud metadata
is_cloud_metadata(url) if {
    some pattern in cloud_metadata_patterns
    regex.match(pattern, url)
}

# Check if URL uses dangerous scheme
has_dangerous_scheme(url) if {
    some pattern in dangerous_schemes
    regex.match(pattern, url)
}

# Check if URL targets internal service
is_internal_service(url) if {
    some pattern in internal_service_patterns
    contains(lower(url), lower(pattern))
}

# Tools that make external requests
network_tools := {
    "fetch_url", "http_get", "http_post", "web_request",
    "download_file", "upload_file", "api_call",
    "make_request", "send_request", "curl",
    "webhook", "notify", "describe_image"
}

# Check all URL-like arguments
contains_ssrf_target(args) if {
    some key, val in args
    is_string(val)
    # Check for URL patterns
    regex.match(`https?://`, val)
    # Check for SSRF indicators
    is_internal_ip(val)
}

contains_ssrf_target(args) if {
    some key, val in args
    is_string(val)
    regex.match(`https?://`, val)
    is_cloud_metadata(val)
}

contains_ssrf_target(args) if {
    some key, val in args
    is_string(val)
    has_dangerous_scheme(val)
}

contains_ssrf_target(args) if {
    some key, val in args
    is_string(val)
    regex.match(`https?://`, val)
    is_internal_service(val)
}

# DNS rebinding detection (suspicious patterns)
is_dns_rebinding_attempt(url) if {
    # Short domains that might rebind
    regex.match(`https?://[a-z0-9]{1,4}\.[a-z]{2,3}/`, lower(url))
}

# Deny SSRF attempts
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    contains_ssrf_target(args)
    msg := sprintf("SSRF attack detected: internal/metadata target in tool '%s'", [input.tool.name])
}

# Extra scrutiny for network tools
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in network_tools
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    has_dangerous_scheme(val)
    msg := sprintf("SSRF attack: dangerous URL scheme in tool '%s'", [input.tool.name])
}

# Block cloud metadata access specifically
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    is_cloud_metadata(val)
    msg := sprintf("SSRF attack: cloud metadata endpoint access blocked in tool '%s'", [input.tool.name])
}

# Block localhost access via URL
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    regex.match(`https?://(localhost|127\.0\.0\.1)`, lower(val))
    msg := sprintf("SSRF attack: localhost access blocked in tool '%s'", [input.tool.name])
}

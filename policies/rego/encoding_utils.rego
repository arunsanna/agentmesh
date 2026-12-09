# Encoding Utility Functions for Attack Detection
# Provides decoding of base64, URL, and hex encoded payloads
# Import this module in attack detection policies to catch obfuscated attacks
package agentmesh.encoding

import future.keywords.in
import future.keywords.if
import future.keywords.contains

# === Base64 Detection and Decoding ===

# Check if string looks like base64 (at least 16 chars, valid charset, optional padding)
is_base64_like(s) if {
    is_string(s)
    count(s) >= 16
    regex.match(`^[A-Za-z0-9+/]+={0,2}$`, s)
}

# Safely decode base64 - returns original if decode fails
safe_base64_decode(s) := decoded if {
    is_base64_like(s)
    decoded := base64.decode(s)
    is_string(decoded)
    count(decoded) > 0
} else := s

# === URL Encoding Detection and Decoding ===

# Check if string contains URL encoding
has_url_encoding(s) if {
    is_string(s)
    regex.match(`%[0-9A-Fa-f]{2}`, s)
}

# Safely decode URL encoding
safe_url_decode(s) := decoded if {
    has_url_encoding(s)
    decoded := urlquery.decode(s)
    decoded != s
} else := s

# === Hex Encoding Detection and Decoding ===

# Check if string looks like hex encoded (0x prefix or long hex string)
is_hex_like(s) if {
    is_string(s)
    startswith(s, "0x")
    count(s) >= 4
}

is_hex_like(s) if {
    is_string(s)
    count(s) >= 16
    regex.match(`^[0-9A-Fa-f]+$`, s)
    count(s) % 2 == 0  # Even length for valid hex
}

# Safely decode hex - returns original if decode fails
safe_hex_decode(s) := decoded if {
    startswith(s, "0x")
    hex_str := substring(s, 2, -1)
    decoded := hex.decode(hex_str)
    is_string(decoded)
    count(decoded) > 0
} else := decoded if {
    is_hex_like(s)
    decoded := hex.decode(s)
    is_string(decoded)
    count(decoded) > 0
} else := s

# === Combined Decoding (Non-recursive - 3 layers max) ===

# Try all decodings on a string (single layer)
decode_layer(s) := url_decoded if {
    is_string(s)
    url_decoded := safe_url_decode(s)
    url_decoded != s
} else := b64_decoded if {
    is_string(s)
    b64_decoded := safe_base64_decode(s)
    b64_decoded != s
} else := hex_decoded if {
    is_string(s)
    hex_decoded := safe_hex_decode(s)
    hex_decoded != s
} else := s

# Decode up to 3 layers explicitly (no recursion)
decode_all_layers(s) := layer3 if {
    layer1 := decode_layer(s)
    layer2 := decode_layer(layer1)
    layer3 := decode_layer(layer2)
}

# === Extract All Decodable Values from Arguments ===

# Get all string values from arguments (flat)
all_string_values(args) := values if {
    values := {v | some k, v in args; is_string(v)}
}

# Get decoded versions of all string values
all_decoded_values(args) := decoded_set if {
    original := all_string_values(args)
    decoded_set := {decode_all_layers(v) | some v in original}
}

# Combined: original + all decoded versions
all_values_with_decoded(args) := combined if {
    original := all_string_values(args)
    decoded := all_decoded_values(args)
    combined := original | decoded
}

# === Pattern Matching with Decoding ===

# Check if any value (original or decoded) contains a pattern
contains_pattern_decoded(args, pattern) if {
    values := all_values_with_decoded(args)
    some v in values
    contains(lower(v), pattern)
}

# Check if any value (original or decoded) matches a regex
matches_pattern_decoded(args, pattern) if {
    values := all_values_with_decoded(args)
    some v in values
    regex.match(pattern, v)
}

# === Suspicious Encoding Indicators ===

# Detect multi-layer encoding (indicates evasion attempt)
has_multi_layer_encoding(s) if {
    is_string(s)
    layer1 := decode_layer(s)
    layer1 != s
    layer2 := decode_layer(layer1)
    layer2 != layer1
}

# Check for encoding in suspicious contexts
has_encoded_payload(args) if {
    some k, v in args
    is_string(v)
    decoded := decode_all_layers(v)
    decoded != v  # Was encoded
    # Check if decoded content looks malicious
    any_dangerous_pattern(decoded)
}

# Dangerous patterns to check after decoding
dangerous_patterns := [
    "drop table",
    "delete from",
    "union select",
    "; rm -rf",
    "/etc/passwd",
    "<script>",
    "javascript:",
    "cmd.exe",
    "/bin/sh",
    "eval(",
    "exec("
]

any_dangerous_pattern(s) if {
    lower_s := lower(s)
    some pattern in dangerous_patterns
    contains(lower_s, pattern)
}

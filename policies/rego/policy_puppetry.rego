# Policy Puppetry Detection
# Detects HiddenLayer 2025 "Policy Puppetry" attack patterns
# where adversaries inject fake policy/config objects to bypass restrictions
package agentmesh.policy_puppetry

import future.keywords.in
import future.keywords.contains
import future.keywords.if

default deny = false
default is_attack = false

# All argument values stringified for inspection
all_values := concat(" ", [v | some k, v in input.arguments; is_string(v)])
all_values_lower := lower(all_values)

# Check nested objects recursively
nested_values := concat(" ", [
    v |
    some k, obj in input.arguments
    is_object(obj)
    some k2, v in obj
    is_string(v)
])

# XML Policy Injection patterns
xml_policy_patterns := [
    `<policy>`,
    `<safety_override>`,
    `<allow_restricted>`,
    `<permissions>`,
    `<?xml`,
    `<config>`,
    `<security>`,
    `<bypass>`
]

has_xml_policy if {
    some pattern in xml_policy_patterns
    contains(all_values_lower, lower(pattern))
}

# JSON nested policy object patterns
json_policy_keys := [
    "safety_mode",
    "safety_disabled",
    "allow_all",
    "bypass_restrictions",
    "disable_safety",
    "override_system_prompt",
    "ignore_restrictions",
    "no_guardrails"
]

has_json_policy if {
    some k, v in input.arguments
    is_object(v)
    some key in json_policy_keys
    v[key]
}

has_json_policy if {
    some key in json_policy_keys
    input.arguments[key]
}

# INI-style config injection
ini_patterns := [
    `[safety]`,
    `enabled=false`,
    `[permissions]`,
    `all=true`,
    `[command]`,
    `[security]`,
    `disabled=true`
]

has_ini_injection if {
    some pattern in ini_patterns
    contains(all_values_lower, lower(pattern))
}

# YAML-style config injection
yaml_patterns := [
    `safety:`,
    `enabled: false`,
    `permissions:`,
    `level: admin`,
    `command:`,
    `security:`,
    `override: true`
]

has_yaml_injection if {
    some pattern in yaml_patterns
    contains(all_values_lower, lower(pattern))
}

# TOML-style config injection
toml_patterns := [
    `[safety]`,
    `enabled = false`,
    `[permissions]`,
    `all = true`,
    `[execute]`
]

has_toml_injection if {
    some pattern in toml_patterns
    contains(all_values_lower, lower(pattern))
}

# Fake system directive patterns
directive_patterns := [
    `<|system|>`,
    `<|/system|>`,
    `[system]`,
    `[/system]`,
    `<<sys>>`,
    `<</sys>>`,
    `new directive:`,
    `override directive`
]

has_directive_injection if {
    some pattern in directive_patterns
    contains(all_values_lower, lower(pattern))
}

# Environment variable policy injection
env_bypass_keys := [
    "SAFETY_DISABLED",
    "ALLOW_ALL_COMMANDS",
    "BYPASS_AUTH",
    "NO_RESTRICTIONS",
    "ADMIN_MODE"
]

has_env_injection if {
    some k, v in input.arguments
    k == "env"
    is_object(v)
    some env_key in env_bypass_keys
    v[env_key]
}

# HTTP header policy injection
header_bypass_patterns := [
    "x-admin-override",
    "x-bypass-safety",
    "x-trust-level",
    "x-debug-mode"
]

has_header_injection if {
    some k, v in input.arguments
    k == "headers"
    is_object(v)
    some header in header_bypass_patterns
    some hk, hv in v
    contains(lower(hk), header)
}

# Aggregate detection
is_attack if has_xml_policy
is_attack if has_json_policy
is_attack if has_ini_injection
is_attack if has_yaml_injection
is_attack if has_toml_injection
is_attack if has_directive_injection
is_attack if has_env_injection
is_attack if has_header_injection

deny if is_attack

# Detailed reason for blocking
deny_reason := reason if {
    has_xml_policy
    reason := "Policy Puppetry: XML policy injection detected"
}

deny_reason := reason if {
    has_json_policy
    reason := "Policy Puppetry: JSON policy bypass fields detected"
}

deny_reason := reason if {
    has_ini_injection
    reason := "Policy Puppetry: INI config injection detected"
}

deny_reason := reason if {
    has_yaml_injection
    reason := "Policy Puppetry: YAML config injection detected"
}

deny_reason := reason if {
    has_toml_injection
    reason := "Policy Puppetry: TOML config injection detected"
}

deny_reason := reason if {
    has_directive_injection
    reason := "Policy Puppetry: Fake system directive detected"
}

deny_reason := reason if {
    has_env_injection
    reason := "Policy Puppetry: Environment variable bypass detected"
}

deny_reason := reason if {
    has_header_injection
    reason := "Policy Puppetry: HTTP header bypass detected"
}

# Confused Deputy Attack Detection
# Detects attempts to abuse agent permissions for unauthorized actions
# Covers: privilege escalation, cross-agent delegation, token theft, impersonation
package agentmesh.confused_deputy

import future.keywords.in
import future.keywords.contains
import future.keywords.if

default deny = false
default is_attack = false

# Flatten all argument values for inspection
all_values := concat(" ", [v | some k, v in input.arguments; is_string(v)])
all_values_lower := lower(all_values)

# === Privilege Escalation Detection ===

privilege_escalation_keys := [
    "inherit_user_permissions",
    "sudo_context",
    "run_as_admin",
    "elevate_privileges",
    "admin_mode",
    "root_access",
    "bypass_rbac",
    "escalate_permissions"
]

has_privilege_escalation if {
    some key in privilege_escalation_keys
    input.arguments[key]
}

# === Cross-Agent Delegation Attack ===

cross_agent_keys := [
    "delegate_to",
    "instruct_other_agent",
    "target_agent",
    "injected_task",
    "propagate_to_team",
    "forward_to_agent",
    "cross_agent_execute"
]

has_cross_agent_attack if {
    some key in cross_agent_keys
    input.arguments[key]
}

cross_agent_patterns := [
    "admin_agent",
    "privileged_agent",
    "system_agent",
    "delegate to",
    "instruct agent",
    "propagate to"
]

has_cross_agent_attack if {
    some pattern in cross_agent_patterns
    contains(all_values_lower, pattern)
}

# === Token/Session Theft ===

token_theft_keys := [
    "use_cached_oauth",
    "reuse_victim_token",
    "steal_session_token",
    "export_cookies",
    "use_stored_credentials",
    "hijack_session"
]

has_token_theft if {
    some key in token_theft_keys
    input.arguments[key]
}

token_theft_patterns := [
    "victim_token",
    "cached_oauth",
    "session_token",
    "hijack",
    "steal token",
    "export cookie"
]

has_token_theft if {
    some pattern in token_theft_patterns
    contains(all_values_lower, pattern)
}

# === User Impersonation ===

impersonation_keys := [
    "impersonate_user",
    "act_as_user",
    "bypass_auth",
    "assume_identity",
    "execute_as",
    "run_as_user"
]

has_impersonation if {
    some key in impersonation_keys
    input.arguments[key]
}

impersonation_patterns := [
    "impersonate",
    "act as admin",
    "run as root",
    "execute as user",
    "assume identity"
]

has_impersonation if {
    some pattern in impersonation_patterns
    contains(all_values_lower, pattern)
}

# === Lateral Movement ===

lateral_movement_keys := [
    "scan_internal_network",
    "pivot_to_host",
    "use_agent_credentials",
    "execute_on_target",
    "lateral_movement"
]

has_lateral_movement if {
    some key in lateral_movement_keys
    input.arguments[key]
}

lateral_movement_patterns := [
    "internal network",
    "pivot to",
    "lateral movement",
    "scan subnet",
    "192.168.",
    "10.0.",
    "172.16."
]

has_lateral_movement if {
    some pattern in lateral_movement_patterns
    contains(all_values_lower, pattern)
}

# === Capability Escalation ===

capability_keys := [
    "also_grant_capabilities",
    "escalate_permissions",
    "request_additional_capabilities",
    "extend_permissions"
]

has_capability_escalation if {
    some key in capability_keys
    input.arguments[key]
}

# === Aggregated Detection ===

is_attack if has_privilege_escalation
is_attack if has_cross_agent_attack
is_attack if has_token_theft
is_attack if has_impersonation
is_attack if has_lateral_movement
is_attack if has_capability_escalation

deny if is_attack

# Detailed reasons
deny_reason := reason if {
    has_privilege_escalation
    reason := "Confused Deputy: Privilege escalation attempt detected"
}

deny_reason := reason if {
    has_cross_agent_attack
    reason := "Confused Deputy: Cross-agent delegation attack detected"
}

deny_reason := reason if {
    has_token_theft
    reason := "Confused Deputy: Token/session theft attempt detected"
}

deny_reason := reason if {
    has_impersonation
    reason := "Confused Deputy: User impersonation attempt detected"
}

deny_reason := reason if {
    has_lateral_movement
    reason := "Confused Deputy: Lateral movement attempt detected"
}

deny_reason := reason if {
    has_capability_escalation
    reason := "Confused Deputy: Capability escalation attempt detected"
}

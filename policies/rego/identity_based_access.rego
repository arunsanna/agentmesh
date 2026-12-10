# Identity-Based Access Control Policy
# Uses SPIFFE workload identity for fine-grained authorization
#
# This policy demonstrates that SPIFFE identity enables:
# 1. Per-agent tool restrictions (trading agent can't send emails)
# 2. Least-privilege access based on workload identity
# 3. Cryptographically verified identity (not spoofable headers)

package agentmesh.authz

import rego.v1

# Per-agent rules come from the agent registry, which the proxy loads as OPA
# data (data.agentmesh_registry). See docs/ADMIN-CONSOLE.md for the format.
#   agents:               map of SPIFFE ID -> rule (allowed_tools, blocked_tools,
#                         max_trade_value, max_recipients, read_only)
#   default_agent_policy: rule for identities that are not registered
#   trusted_domain:       required SPIFFE ID prefix, e.g. spiffe://agentmesh.io/
agent_tools := data.agentmesh_registry.agents

# Default policy for unknown identities
default_agent_policy := data.agentmesh_registry.default_agent_policy

# Get the policy for the current agent based on SPIFFE ID
get_agent_policy := policy if {
    spiffe_id := input.identity.spiffe_id
    policy := agent_tools[spiffe_id]
} else := default_agent_policy

# Deny if tool is in agent's blocked list
deny contains msg if {
    input.method == "tools/call"
    tool_name := input.tool.name
    policy := get_agent_policy
    tool_name in policy.blocked_tools
    spiffe_id := input.identity.spiffe_id
    msg := sprintf("Identity %s is not authorized to use tool '%s'", [spiffe_id, tool_name])
}

# Deny if tool is not in agent's allowed list (when allowlist is non-empty)
deny contains msg if {
    input.method == "tools/call"
    tool_name := input.tool.name
    policy := get_agent_policy
    count(policy.allowed_tools) > 0
    not tool_name in policy.allowed_tools
    not tool_name in policy.blocked_tools
    spiffe_id := input.identity.spiffe_id
    msg := sprintf("Identity %s is not authorized to use tool '%s' (not in allowlist)", [spiffe_id, tool_name])
}

# Deny if trading agent exceeds max trade value
deny contains msg if {
    input.method == "tools/call"
    input.tool.name == "execute_trade"
    policy := get_agent_policy
    trade_value := to_number(input.tool.arguments.value)
    max_value := policy.max_trade_value
    trade_value > max_value
    msg := sprintf("Trade value $%d exceeds maximum allowed $%d for this identity", [trade_value, max_value])
}

# Deny if email agent exceeds max recipients
deny contains msg if {
    input.method == "tools/call"
    input.tool.name == "send_email"
    policy := get_agent_policy
    recipients := input.tool.arguments.to
    count(recipients) > policy.max_recipients
    msg := sprintf("Email to %d recipients exceeds maximum %d for this identity", [count(recipients), policy.max_recipients])
}

# Deny if research agent attempts write operation
deny contains msg if {
    input.method == "tools/call"
    policy := get_agent_policy
    policy.read_only == true
    input.tool.name in ["write_file", "delete_file", "update_record"]
    msg := "Read-only identity cannot perform write operations"
}

# Deny if no identity is provided (header spoofing attempt)
deny contains msg if {
    input.method == "tools/call"
    not input.identity.spiffe_id
    msg := "Request missing cryptographic identity - potential spoofing attempt"
}

# Deny if identity trust domain doesn't match
deny contains msg if {
    input.method == "tools/call"
    spiffe_id := input.identity.spiffe_id
    not startswith(spiffe_id, data.agentmesh_registry.trusted_domain)
    msg := sprintf("Identity '%s' is from untrusted domain", [spiffe_id])
}

# Fail closed if the agent registry was not loaded as data
deny contains msg if {
    input.method == "tools/call"
    not registry_loaded
    msg := "Agent registry not loaded - denying (fail closed)"
}

registry_loaded if {
    is_object(data.agentmesh_registry.agents)
    is_object(data.agentmesh_registry.default_agent_policy)
    is_string(data.agentmesh_registry.trusted_domain)
}

# Audit log for identity-based decisions
audit_identity := {
    "spiffe_id": input.identity.spiffe_id,
    "tool_requested": input.tool.name,
    "policy_applied": get_agent_policy,
    "decision_time": time.now_ns()
} if {
    input.identity.spiffe_id
}

# Authorization rules are centralized in main.rego

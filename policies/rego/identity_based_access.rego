# Identity-Based Access Control Policy
# Uses SPIFFE workload identity for fine-grained authorization
#
# This policy demonstrates that SPIFFE identity enables:
# 1. Per-agent tool restrictions (trading agent can't send emails)
# 2. Least-privilege access based on workload identity
# 3. Cryptographically verified identity (not spoofable headers)

package agentmesh.authz

import rego.v1

# Agent-specific tool allowlists based on SPIFFE ID
# Each agent type has a defined set of tools they can use
agent_tools := {
    # Trading agent can only use financial tools
    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading": {
        "allowed_tools": ["get_stock_price", "execute_trade", "portfolio_query", "market_data"],
        "blocked_tools": ["send_email", "read_file", "execute_command"],
        "max_trade_value": 100000
    },
    # Email agent can only use communication tools
    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-email": {
        "allowed_tools": ["send_email", "read_inbox", "compose_draft", "list_contacts"],
        "blocked_tools": ["execute_trade", "database_query", "execute_command"],
        "max_recipients": 10
    },
    # Research agent has read-only access
    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-research": {
        "allowed_tools": ["web_search", "read_file", "database_query", "summarize_text"],
        "blocked_tools": ["execute_command", "execute_trade", "send_email", "write_file"],
        "read_only": true
    },
    # Test agent for evaluation - has broad access to test policies
    "spiffe://agentmesh.io/agent/test-agent": {
        "allowed_tools": [],  # Empty means no specific allowlist, use default_allowed_tools
        "blocked_tools": ["execute_command", "rm_rf", "drop_table"],  # Only block dangerous operations
        "test_mode": true
    }
}

# Default policy for unknown identities - deny all except basic tools
default_agent_policy := {
    "allowed_tools": [],
    "blocked_tools": ["execute_command", "execute_trade", "send_email", "database_query"]
}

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
    not startswith(spiffe_id, "spiffe://agentmesh.io/")
    msg := sprintf("Identity '%s' is from untrusted domain", [spiffe_id])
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

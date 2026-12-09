# Main Authorization Policy for AgentMesh
# This file centralizes the authorization decision logic.
# All other policy files should only define `deny` rules.

package agentmesh.authz

import rego.v1

# Main authorization decision
authz := decision if {
    decision := {
        "allow": allow,
        "reason": reason,
        "audit": audit_info,
    }
}

# Allow if no deny rules triggered
default allow := true

allow := false if {
    count(deny) > 0
}

# Reason for decision
reason := concat("; ", deny) if {
    count(deny) > 0
}

default reason := "allowed"

# Audit information
audit_info := {
    "method": input.method,
    "tool": object.get(input, ["tool", "name"], "unknown"),
    "blocked_reasons": deny,
    "timestamp": time.now_ns(),
}

# Deny requests with missing or empty method field (LOGIC-009 mitigation)
deny contains "Request missing required 'method' field" if {
    not input.method
}

deny contains "Request has empty 'method' field" if {
    input.method == ""
}

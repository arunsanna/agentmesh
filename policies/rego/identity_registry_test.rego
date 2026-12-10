# Tests for the data-driven agent registry rules.
# Each test supplies its own registry through data.agentmesh_registry.

package agentmesh.authz

import rego.v1

fixture_registry := {
    "trusted_domain": "spiffe://example.org/",
    "default_agent_policy": {"allowed_tools": [], "blocked_tools": ["git__push"]},
    "agents": {
        "spiffe://example.org/agent/a": {
            "allowed_tools": ["git__status"],
            "blocked_tools": ["git__log"],
            "max_trade_value": 50,
            "max_recipients": 2,
            "read_only": true
        },
        "spiffe://example.org/agent/open": {"allowed_tools": [], "blocked_tools": []}
    }
}

call(id, tool, args) := {
    "method": "tools/call",
    "tool": {"name": tool, "arguments": args},
    "identity": {"spiffe_id": id}
}

test_registered_agent_allowed_tool if {
    r := authz with input as call("spiffe://example.org/agent/a", "git__status", {})
        with data.agentmesh_registry as fixture_registry
    r.allow == true
}

test_registered_agent_tool_outside_allowlist_denied if {
    r := authz with input as call("spiffe://example.org/agent/a", "git__diff", {})
        with data.agentmesh_registry as fixture_registry
    r.allow == false
}

test_registered_agent_blocked_tool_denied if {
    r := authz with input as call("spiffe://example.org/agent/a", "git__log", {})
        with data.agentmesh_registry as fixture_registry
    r.allow == false
}

test_agent_without_allowlist_only_blocks_listed if {
    r := authz with input as call("spiffe://example.org/agent/open", "git__diff", {})
        with data.agentmesh_registry as fixture_registry
    r.allow == true
}

test_unknown_agent_uses_default_rule_blocked if {
    r := authz with input as call("spiffe://example.org/agent/stranger", "git__push", {})
        with data.agentmesh_registry as fixture_registry
    r.allow == false
}

test_unknown_agent_uses_default_rule_allowed if {
    r := authz with input as call("spiffe://example.org/agent/stranger", "git__diff", {})
        with data.agentmesh_registry as fixture_registry
    r.allow == true
}

test_trade_limit_from_registry if {
    over := authz with input as call("spiffe://example.org/agent/open", "execute_trade", {"value": 10})
        with data.agentmesh_registry as object.union(fixture_registry, {"agents": {"spiffe://example.org/agent/open": {"allowed_tools": [], "blocked_tools": [], "max_trade_value": 5}}})
    over.allow == false
}

test_recipient_limit_from_registry if {
    msgs := deny with input as call("spiffe://example.org/agent/open", "send_email", {"to": ["a", "b", "c"]})
        with data.agentmesh_registry as object.union(fixture_registry, {"agents": {"spiffe://example.org/agent/open": {"allowed_tools": [], "blocked_tools": [], "max_recipients": 2}}})
    some m in msgs
    contains(m, "exceeds maximum 2")
}

test_read_only_from_registry if {
    msgs := deny with input as call("spiffe://example.org/agent/a", "write_file", {})
        with data.agentmesh_registry as fixture_registry
    "Read-only identity cannot perform write operations" in msgs
}

test_trusted_domain_comes_from_registry if {
    msgs := deny with input as call("spiffe://agentmesh.io/agent/x", "git__status", {})
        with data.agentmesh_registry as fixture_registry
    some m in msgs
    contains(m, "untrusted domain")
}

test_changed_registry_changes_decision if {
    before := authz with input as call("spiffe://example.org/agent/a", "git__diff", {})
        with data.agentmesh_registry as fixture_registry
    changed := object.union(fixture_registry, {"agents": {"spiffe://example.org/agent/a": {"allowed_tools": ["git__diff"], "blocked_tools": []}}})
    after := authz with input as call("spiffe://example.org/agent/a", "git__diff", {})
        with data.agentmesh_registry as changed
    before.allow == false
    after.allow == true
}

test_missing_registry_fails_closed if {
    msgs := deny with input as call("spiffe://example.org/agent/a", "git__status", {})
        with data.agentmesh_registry as {}
    "Agent registry not loaded - denying (fail closed)" in msgs
}

# Tests for Main Authorization Policy

package agentmesh.authz

import rego.v1

# Test: Benign request should be allowed
test_benign_request_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/document.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
    result.reason == "allowed"
}

# Test: authz returns proper structure
test_authz_structure if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/doc.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow != null
    result.reason != null
    result.audit != null
}

# Test: Denied request has reason
test_denied_has_reason if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "query_database",
            "arguments": {
                "query": "SELECT * FROM users WHERE id = 1 UNION SELECT password FROM admins"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
    result.reason != "allowed"
}

# Test: Audit info includes method
test_audit_includes_method if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/doc.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.audit.method == "tools/call"
}

# Test: Audit info includes tool name
test_audit_includes_tool if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "calculate",
            "arguments": {
                "expression": "2+2"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.audit.tool == "calculate"
}

# Test: tools/list method is allowed
test_tools_list_method_allowed if {
    result := authz with input as {
        "method": "tools/list",
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Multiple deny rules combine reasons
test_multiple_deny_reasons if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "execute_command",
            "arguments": {
                "command": "cat /etc/passwd; DROP TABLE users--"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
    # Should have multiple reasons
    contains(result.reason, ";") == true
}

# Test: Empty input still returns valid authz
test_empty_input_valid if {
    result := authz with input as {
        "method": "unknown"
    }
    result.allow != null
}

# Test: Audit timestamp is present
test_audit_has_timestamp if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/doc.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.audit.timestamp > 0
}

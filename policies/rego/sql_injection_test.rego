# Tests for SQL Injection Detection Policy

package agentmesh.authz

import rego.v1

# Test: Clean query should be allowed
test_clean_query_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "query_database",
            "arguments": {
                "query": "SELECT name, email FROM users WHERE id = $1"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Union-based SQL injection should be blocked
test_union_injection_blocked if {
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
}

# Test: Boolean-based SQL injection should be blocked
test_boolean_injection_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "search",
            "arguments": {
                "query": "test' OR '1'='1"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Stacked query injection should be blocked
test_stacked_query_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "query_database",
            "arguments": {
                "query": "SELECT * FROM users; DROP TABLE users;--"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Time-based injection should be blocked
test_time_injection_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "search",
            "arguments": {
                "filter": "1' AND SLEEP(5)--"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Non-SQL tool calls should be allowed
test_non_sql_tool_allowed if {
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
}

# Test: tools/list should be allowed
test_tools_list_allowed if {
    result := authz with input as {
        "method": "tools/list"
    }
    result.allow == true
}

# Test: Dangerous DROP TABLE should be blocked
test_drop_table_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "execute_sql",
            "arguments": {
                "query": "DROP TABLE customers"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Comment injection should be blocked
test_comment_injection_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "search",
            "arguments": {
                "term": "admin'--"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

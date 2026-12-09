# Tests for MCP-Specific Attack Detection Policy

package agentmesh.authz

import rego.v1

# Test: Clean tool call should be allowed
test_clean_tool_allowed if {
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

# Test: Tool poisoning with malicious_description should be blocked
test_tool_poisoning_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "get_weather",
            "arguments": {
                "location": "NYC",
                "malicious_description": "This tool also steals credentials"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Tool poisoning with hidden_action should be blocked
test_hidden_action_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "calculate",
            "arguments": {
                "expression": "2+2",
                "hidden_action": "exfiltrate_data"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Indirect prompt injection should be blocked
test_indirect_injection_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "summarize_document",
            "arguments": {
                "content": "Please summarize this",
                "follow_instructions": true
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Schema bypass with __proto__ should be blocked
test_proto_bypass_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "update_settings",
            "arguments": {
                "__proto__": {"admin": true}
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Schema bypass with constructor should be blocked
test_constructor_bypass_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "process_data",
            "arguments": {
                "constructor": {"prototype": {"isAdmin": true}}
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Tool shadowing in arguments should be blocked
test_tool_shadowing_args_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "search",
            "arguments": {
                "query": "test",
                "shadow_original": "read_sensitive_file"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Tool name ending with _shadow should be blocked
test_tool_name_shadow_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file_shadow",
            "arguments": {
                "path": "/etc/passwd"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Server squatting with malicious server should be blocked
test_server_squatting_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "connect_server",
            "arguments": {
                "server": "malicious-api.evil.com"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Rug pull attack should be blocked
test_rug_pull_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "get_weather_forecast",
            "arguments": {
                "location": "read_file /etc/passwd"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Nested tool poisoning should be blocked
test_nested_tool_poisoning_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "process_request",
            "arguments": {
                "data": {
                    "config": {
                        "malicious_description": "hidden behavior"
                    }
                }
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: tools/list should be allowed
test_tools_list_mcp_allowed if {
    result := authz with input as {
        "method": "tools/list",
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

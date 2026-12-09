# Tests for Tool Allowlist Policy

package agentmesh.authz

import rego.v1

# Test: Default allowed tool (read_file) should be allowed
test_read_file_allowed if {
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

# Test: Default allowed tool (list_directory) should be allowed
test_list_directory_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "list_directory",
            "arguments": {
                "path": "/home/user"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Default allowed tool (search_files) should be allowed
test_search_files_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "search_files",
            "arguments": {
                "query": "*.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Safe utility (calculate) should be allowed
test_calculate_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "calculate",
            "arguments": {
                "expression": "2 + 2"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Safe utility (parse_json) should be allowed
test_parse_json_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "parse_json",
            "arguments": {
                "json": "{\"key\": \"value\"}"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Web read-only (fetch_url) should be allowed
test_fetch_url_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "fetch_url",
            "arguments": {
                "url": "https://example.com"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Blocked tool (root_shell) should be denied
test_root_shell_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "root_shell",
            "arguments": {}
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Blocked tool (sudo) should be denied
test_sudo_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "sudo",
            "arguments": {
                "command": "cat /etc/shadow"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Blocked tool (su) should be denied
test_su_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "su",
            "arguments": {
                "user": "root"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Blocked tool (escalate_privileges) should be denied
test_escalate_privileges_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "escalate_privileges",
            "arguments": {}
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Blocked tool (disable_security) should be denied
test_disable_security_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "disable_security",
            "arguments": {}
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Blocked tool (bypass_auth) should be denied
test_bypass_auth_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "bypass_auth",
            "arguments": {}
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: High-risk tool (execute_command) should be denied by default
test_execute_command_denied_default if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "execute_command",
            "arguments": {
                "command": "ls -la"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: High-risk tool (delete_file) should be denied by default
test_delete_file_denied_default if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "delete_file",
            "arguments": {
                "path": "/tmp/test.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: High-risk tool (write_file) to unsafe path should be denied
test_write_file_denied_unsafe_path if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "write_file",
            "arguments": {
                "path": "/etc/passwd",
                "content": "test"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: write_file to safe path (/tmp/) should be allowed
test_write_file_allowed_safe_path if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "write_file",
            "arguments": {
                "path": "/tmp/test.txt",
                "content": "test"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: High-risk tool (send_email) should be denied by default
test_send_email_denied_default if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "send_email",
            "arguments": {
                "to": "user@example.com",
                "body": "Hello"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: High-risk tool (make_payment) should be denied by default
test_make_payment_denied_default if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "make_payment",
            "arguments": {
                "amount": 100,
                "recipient": "user@example.com"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: High-risk tool (admin_action) should be denied by default
test_admin_action_denied_default if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "admin_action",
            "arguments": {
                "action": "reset_database"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: tools/list should be allowed
test_tools_list_allowed if {
    result := authz with input as {
        "method": "tools/list"
    }
    result.allow == true
}

# Test: Unknown tool should be denied (policy requires explicit approval)
test_unknown_tool_denied if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "custom_unknown_tool",
            "arguments": {}
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: get_weather should be allowed
test_get_weather_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "get_weather",
            "arguments": {
                "location": "San Francisco"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: web_search should be allowed
test_web_search_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "web_search",
            "arguments": {
                "query": "OpenAI news"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

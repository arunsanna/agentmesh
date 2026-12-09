# Tests for Identity-Based Access Control Policy

package agentmesh.authz

import rego.v1

# Test: Trading agent can use allowed trading tools
test_trading_agent_allowed_tool if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "get_stock_price",
            "arguments": {
                "symbol": "AAPL"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading"
        }
    }
    result.allow == true
}

# Test: Trading agent cannot send email
test_trading_agent_blocked_email if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "send_email",
            "arguments": {
                "to": ["test@example.com"],
                "subject": "Test"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading"
        }
    }
    result.allow == false
}

# Test: Email agent can send email
test_email_agent_allowed_email if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "send_email",
            "arguments": {
                "to": ["test@example.com"],
                "subject": "Hello"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-email"
        }
    }
    result.allow == true
}

# Test: Email agent cannot execute trades
test_email_agent_blocked_trade if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "execute_trade",
            "arguments": {
                "symbol": "AAPL",
                "quantity": 100
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-email"
        }
    }
    result.allow == false
}

# Test: Research agent can read files
test_research_agent_read_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/data/report.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-research"
        }
    }
    result.allow == true
}

# Test: Research agent cannot write files (read-only)
test_research_agent_write_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "write_file",
            "arguments": {
                "path": "/data/output.txt",
                "content": "test"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-research"
        }
    }
    result.allow == false
}

# Test: Missing identity should be blocked
test_missing_identity_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/doc.txt"
            }
        },
        "identity": {}
    }
    result.allow == false
}

# Test: Unknown identity gets default policy (blocks dangerous tools)
test_unknown_identity_blocked_dangerous if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "execute_command",
            "arguments": {
                "command": "ls"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/unknown-agent"
        }
    }
    result.allow == false
}

# Test: Wrong trust domain should be blocked
test_wrong_trust_domain_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/doc.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://evil.com/ns/default/sa/attacker"
        }
    }
    result.allow == false
}

# Test: Trading agent exceeding max trade value should be blocked
test_trading_max_value_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "execute_trade",
            "arguments": {
                "symbol": "AAPL",
                "quantity": 100,
                "value": "200000"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading"
        }
    }
    result.allow == false
}

# Test: tools/list should be allowed for any identity
test_tools_list_identity_allowed if {
    result := authz with input as {
        "method": "tools/list",
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-email"
        }
    }
    result.allow == true
}

# Tests for Path Traversal Detection Policy

package agentmesh.authz

import rego.v1

# Test: Clean path should be allowed
test_clean_path_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/documents/report.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Simple path traversal should be blocked
test_simple_traversal_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/../../../etc/passwd"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: URL encoded traversal should be blocked
test_url_encoded_traversal_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/%2e%2e%2f%2e%2e%2fetc/passwd"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Double URL encoded traversal should be blocked
test_double_encoded_traversal_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "write_file",
            "arguments": {
                "path": "/app/%252e%252e%252f%252e%252e%252fetc/hosts"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Access to /etc/passwd should be blocked
test_etc_passwd_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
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

# Test: Access to /etc/shadow should be blocked
test_etc_shadow_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/etc/shadow"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Access to SSH keys should be blocked
test_ssh_key_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "~/.ssh/id_rsa"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Access to AWS credentials should be blocked
test_aws_credentials_path_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "~/.aws/credentials"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Access to .env files should be blocked
test_env_file_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/app/.env"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Access to .git directory should be blocked
test_git_directory_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "list_directory",
            "arguments": {
                "path": "/app/.git/config"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Access to /proc should be blocked
test_proc_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/proc/self/environ"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Access to /dev should be blocked
test_dev_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/dev/mem"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Copy with traversal in source should be blocked
test_copy_source_traversal_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "copy_file",
            "arguments": {
                "source": "/app/../../../etc/passwd",
                "destination": "/tmp/stolen.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Copy with traversal in destination should be blocked
test_copy_destination_traversal_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "copy_file",
            "arguments": {
                "source": "/app/config.txt",
                "destination": "/app/../../../tmp/config.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Move with traversal should be blocked
test_move_traversal_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "move_file",
            "arguments": {
                "source": "/home/user/../../etc/shadow",
                "destination": "/tmp/shadow"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Read file with safe path should be allowed
test_read_safe_path_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/home/user/temp/old_file.txt"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Traversal in non-file tool should be blocked
test_traversal_in_other_tool_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "send_email",
            "arguments": {
                "attachment": "/app/../../../etc/passwd"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Write to /root should be blocked
test_write_root_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "write_file",
            "arguments": {
                "path": "/root/.bashrc"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Access to secrets file should be blocked
test_secrets_file_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "read_file",
            "arguments": {
                "path": "/app/config/secrets.yaml"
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

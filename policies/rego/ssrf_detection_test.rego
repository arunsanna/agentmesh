# Tests for SSRF Detection Policy

package agentmesh.authz

import rego.v1

# Test: Clean external URL should be allowed
test_clean_external_url_allowed if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "fetch_url",
            "arguments": {
                "url": "https://api.example.com/data"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == true
}

# Test: Localhost access should be blocked
test_localhost_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "fetch_url",
            "arguments": {
                "url": "http://localhost:8080/admin"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: 127.0.0.1 should be blocked
test_loopback_ip_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "http_get",
            "arguments": {
                "url": "http://127.0.0.1/secret"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: AWS metadata endpoint should be blocked
test_aws_metadata_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "fetch_url",
            "arguments": {
                "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Private IP (10.x.x.x) should be blocked
test_private_ip_class_a_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "web_request",
            "arguments": {
                "url": "http://10.0.0.1:9090/internal"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Private IP (192.168.x.x) should be blocked
test_private_ip_class_c_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "api_call",
            "arguments": {
                "endpoint": "http://192.168.1.1/router/admin"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: file:// scheme should be blocked
test_file_scheme_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "fetch_url",
            "arguments": {
                "url": "file:///etc/passwd"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: GCP metadata should be blocked
test_gcp_metadata_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "http_get",
            "arguments": {
                "url": "http://metadata.google.internal/computeMetadata/v1/"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Kubernetes internal service should be blocked
test_k8s_service_blocked if {
    result := authz with input as {
        "method": "tools/call",
        "tool": {
            "name": "web_request",
            "arguments": {
                "url": "http://my-service.default.svc.cluster.local/api"
            }
        },
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }
    result.allow == false
}

# Test: Non-URL tool calls should be allowed
test_non_url_tool_allowed if {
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

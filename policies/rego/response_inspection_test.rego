# Tests for Response Inspection Policy

package agentmesh.authz

import rego.v1

# Test: Clean response should be allowed
test_clean_response_allowed if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 1024,
        "result": {
            "data": "Hello, world!",
            "status": "success"
        }
    }
    result.allow == true
}

# Test: Response with API key should be blocked
test_response_with_api_key_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 2048,
        "result": {
            "config": "api_key=sk_live_EXAMPLE_NOT_A_REAL_KEY",
            "message": "Configuration loaded"
        }
    }
    result.allow == false
}

# Test: Response with Bearer token should be blocked
test_response_with_bearer_token_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 1500,
        "result": {
            "authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        }
    }
    result.allow == false
}

# Test: Response with password should be blocked
test_response_with_password_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 512,
        "result": {
            "credentials": "password=SuperSecret123!@#"
        }
    }
    result.allow == false
}

# Test: Response with private key should be blocked
test_response_with_private_key_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 3000,
        "result": {
            "key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."
        }
    }
    result.allow == false
}

# Test: Response with AWS credentials should be blocked
test_response_with_aws_creds_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 1024,
        "result": {
            "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        }
    }
    result.allow == false
}

# Test: Response with database connection string should be blocked
test_response_with_db_connection_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 2048,
        "result": {
            "database": "postgres://user:password@localhost:5432/mydb"
        }
    }
    result.allow == false
}

# Test: Response with JWT token should be blocked
test_response_with_jwt_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 1024,
        "result": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    }
    result.allow == false
}

# Test: Response with SSH key should be blocked
test_response_with_ssh_key_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 1024,
        "result": {
            "public_key": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC8..."
        }
    }
    result.allow == false
}

# Test: Response exceeding size limit should be blocked
test_response_size_limit_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 2097152,  # 2MB (exceeds 1MB limit)
        "result": {
            "data": "large data"
        }
    }
    result.allow == false
}

# Test: Response with large base64 blob should be blocked
test_response_with_large_base64_blocked if {
    # Create a 300-character base64 string
    base64_data := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkw"
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 500,
        "result": {
            "encoded_data": base64_data
        }
    }
    result.allow == false
}

# Test: Response with .env file content should be blocked
test_response_with_env_file_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 1024,
        "result": "DATABASE_URL=postgres://user:pass@localhost:5432/db\nAPI_KEY=secret123\nSECRET_KEY=supersecret"
    }
    result.allow == false
}

# Test: Response with credentials.json content should be blocked
test_response_with_credentials_json_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 2048,
        "result": {
            "client_id": "12345",
            "client_secret": "abcdefghijk",
            "refresh_token": "xyz123",
            "private_key": "-----BEGIN PRIVATE KEY-----\n..."
        }
    }
    result.allow == false
}

# Test: Nested sensitive data should be blocked
test_nested_sensitive_data_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 2048,
        "result": {
            "user": {
                "name": "John Doe",
                "settings": {
                    "api_credentials": "api_key=sk_test_1234567890abcdefghij"
                }
            }
        }
    }
    result.allow == false
}

# Test: Response with credit card number should be blocked
test_response_with_credit_card_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 512,
        "result": {
            "payment": "4532-1234-5678-9010"
        }
    }
    result.allow == false
}

# Test: Response with SSN should be blocked
test_response_with_ssn_blocked if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 256,
        "result": {
            "ssn": "123-45-6789"
        }
    }
    result.allow == false
}

# Test: Normal file read response should be allowed
test_normal_file_read_allowed if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 1024,
        "result": {
            "content": "This is a normal text file.\nIt contains no secrets.\nJust plain text.",
            "filename": "document.txt"
        }
    }
    result.allow == true
}

# Test: JSON response without sensitive data should be allowed
test_json_response_allowed if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 512,
        "result": {
            "users": [
                {"id": 1, "name": "Alice"},
                {"id": 2, "name": "Bob"}
            ],
            "total": 2
        }
    }
    result.allow == true
}

# Test: Error response should be allowed (no result field)
test_error_response_allowed if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 256,
        "error": {
            "code": -32000,
            "message": "Access denied"
        }
    }
    result.allow == true
}

# Test: Empty response should be allowed
test_empty_response_allowed if {
    result := authz with input as {
        "method": "response/inspect",
        "response_size": 50,
        "result": {}
    }
    result.allow == true
}

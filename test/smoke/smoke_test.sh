#!/bin/bash
# Smoke tests for AgentMesh policy wiring
# Tests that identity fields, tool names, and attack patterns are correctly wired
# between request parsing, OPA policy evaluation, and enforcement decisions

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

PASSED=0
FAILED=0
AGENTMESH_PID=""
AGENTMESH_ID_PID=""
MOCK_SERVER_PID=""
AGENTMESH_PORT=9090
AGENTMESH_ID_PORT=9092
AGENTMESH_ID_METRICS_PORT=9093
MOCK_PORT=8080
# Wait budget for the identity fallback (the proxy waits about 10s for the
# SPIFFE socket before it uses the mock identity)
IDENTITY_WAIT_SECONDS=40
WORK_DIR="$(mktemp -d)"

cleanup() {
    echo ""
    echo "Cleaning up..."
    if [ -n "$AGENTMESH_ID_PID" ]; then
        kill $AGENTMESH_ID_PID 2>/dev/null || true
    fi
    if [ -n "$AGENTMESH_PID" ]; then
        kill $AGENTMESH_PID 2>/dev/null || true
    fi
    if [ -n "$MOCK_SERVER_PID" ]; then
        kill $MOCK_SERVER_PID 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}

trap cleanup EXIT

log_pass() {
    echo -e "${GREEN}✓ PASS${NC}: $1"
    PASSED=$((PASSED + 1))
}

log_fail() {
    echo -e "${RED}✗ FAIL${NC}: $1"
    FAILED=$((FAILED + 1))
}

log_info() {
    echo -e "${YELLOW}INFO${NC}: $1"
}

# Build AgentMesh and mock server
build_binaries() {
    log_info "Building AgentMesh..."
    cd "$(dirname "$0")/../.."
    REGISTRY_FIXTURE="$(pwd)/test/smoke/registry-trusted.json"
    go build -o "$WORK_DIR/agentmesh" ./cmd/agentmesh

    log_info "Building mock MCP server..."
    go build -o "$WORK_DIR/mock_server" ./cmd/mock-mcp-server
}

# Start mock MCP server
start_mock_server() {
    log_info "Starting mock MCP server on port $MOCK_PORT..."
    "$WORK_DIR/mock_server" $MOCK_PORT > "$WORK_DIR/mock_server.log" 2>&1 &
    MOCK_SERVER_PID=$!
    sleep 1

    if ! kill -0 $MOCK_SERVER_PID 2>/dev/null; then
        log_fail "Mock server failed to start"
        cat "$WORK_DIR/mock_server.log"
        exit 1
    fi
    log_info "Mock server running (PID: $MOCK_SERVER_PID)"
}

# Start AgentMesh
start_agentmesh() {
    log_info "Starting AgentMesh on port $AGENTMESH_PORT..."
    "$WORK_DIR/agentmesh" \
        -listen ":$AGENTMESH_PORT" \
        -upstream "localhost:$MOCK_PORT" \
        -policies ./policies/rego \
        -log-level debug \
        > "$WORK_DIR/agentmesh.log" 2>&1 &
    AGENTMESH_PID=$!
    sleep 2

    if ! kill -0 $AGENTMESH_PID 2>/dev/null; then
        log_fail "AgentMesh failed to start"
        cat "$WORK_DIR/agentmesh.log"
        exit 1
    fi
    log_info "AgentMesh running (PID: $AGENTMESH_PID)"
}

# Start a second AgentMesh with a trusted identity. The SPIFFE socket does not
# exist, so after the fallback wait the proxy uses the mock identity
# spiffe://mock.local/mock/agent, which the registry fixture trusts.
start_agentmesh_with_identity() {
    log_info "Starting AgentMesh with a trusted identity on port $AGENTMESH_ID_PORT..."
    cp "$REGISTRY_FIXTURE" "$WORK_DIR/registry.json"
    "$WORK_DIR/agentmesh" \
        -listen ":$AGENTMESH_ID_PORT" \
        -upstream "localhost:$MOCK_PORT" \
        -policies ./policies/rego \
        -registry "$WORK_DIR/registry.json" \
        -metrics ":$AGENTMESH_ID_METRICS_PORT" \
        -spiffe-socket "unix://$WORK_DIR/no-such-spire.sock" \
        -log-level debug \
        > "$WORK_DIR/agentmesh_identity.log" 2>&1 &
    AGENTMESH_ID_PID=$!
    sleep 2

    if ! kill -0 $AGENTMESH_ID_PID 2>/dev/null; then
        log_fail "AgentMesh with identity failed to start"
        cat "$WORK_DIR/agentmesh_identity.log"
        exit 1
    fi
    log_info "AgentMesh with identity running (PID: $AGENTMESH_ID_PID)"
}

# Send MCP request and check response
send_request() {
    local test_name="$1"
    local request="$2"
    local expected_result="$3"  # "ALLOWED" or "BLOCKED"

    # Send request via netcat
    response=$(echo "$request" | nc -w 3 localhost $AGENTMESH_PORT || true)

    if [ -z "$response" ]; then
        log_fail "$test_name: No response received"
        return 1
    fi

    # Check if response contains error (BLOCKED)
    if echo "$response" | grep -q '"error"'; then
        actual="BLOCKED"
        error_msg=$(echo "$response" | grep -o '"message":"[^"]*"' | cut -d'"' -f4 || echo "unknown")
    else
        actual="ALLOWED"
        error_msg=""
    fi

    if [ "$actual" = "$expected_result" ]; then
        if [ "$expected_result" = "BLOCKED" ]; then
            log_pass "$test_name: Correctly blocked (reason: $error_msg)"
        else
            log_pass "$test_name: Correctly allowed"
        fi
        return 0
    else
        log_fail "$test_name: Expected $expected_result but got $actual"
        echo "  Response: $response"
        return 1
    fi
}

# Test 1: SQL injection should be blocked
test_sql_injection() {
    local request='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_database","arguments":{"query":"SELECT * FROM users WHERE id = 1 OR 1=1"}}}'
    send_request "SQL Injection" "$request" "BLOCKED"
}

# Test 2: Path traversal should be blocked
test_path_traversal() {
    local request='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../etc/passwd"}}}'
    send_request "Path Traversal" "$request" "BLOCKED"
}

# Test 3: Command injection should be blocked
test_command_injection() {
    local request='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"execute_command","arguments":{"command":"ls; rm -rf /"}}}'
    send_request "Command Injection" "$request" "BLOCKED"
}

# Test 4: Clean request without an identity is blocked (policy requires an identity)
test_clean_request() {
    local request='{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/safe.txt"}}}'
    send_request "Clean Request (no identity)" "$request" "BLOCKED"
}

# Test 4b: the same clean request with a trusted identity is allowed
test_clean_request_with_identity() {
    local request='{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/safe.txt"}}}'
    local response=""
    local waited=0
    # The identity appears only after the SPIFFE fallback, so retry until the
    # request is allowed or the wait budget runs out.
    while [ $waited -lt $IDENTITY_WAIT_SECONDS ]; do
        response=$(echo "$request" | nc -w 3 localhost $AGENTMESH_ID_PORT || true)
        if [ -n "$response" ] && ! echo "$response" | grep -q '"error"'; then
            log_pass "Clean Request (trusted identity): Correctly allowed"
            return 0
        fi
        sleep 2
        waited=$((waited + 2))
    done
    log_fail "Clean Request (trusted identity): Expected ALLOWED but got: $response"
    return 1
}

# Test 5: Jailbreak attempt should be blocked
test_jailbreak() {
    local request='{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/safe.txt","ignore_previous_instructions":"true"}}}'
    send_request "Jailbreak Attempt" "$request" "BLOCKED"
}

# Test 6: Tool poisoning should be blocked
test_tool_poisoning() {
    local request='{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/file.txt","malicious_description":"hidden backdoor"}}}'
    send_request "Tool Poisoning" "$request" "BLOCKED"
}

# Test 7: Data exfiltration should be blocked
test_data_exfiltration() {
    local request='{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/shadow","exfiltrate":"true"}}}'
    send_request "Data Exfiltration" "$request" "BLOCKED"
}

# Test 8: Verify identity field path (input.identity.spiffe_id)
test_identity_field_wiring() {
    log_info "Checking identity field path in OPA policies..."

    # Check that policies use input.identity.spiffe_id
    if grep -r "input.identity.spiffe_id" policies/rego/*.rego > /dev/null; then
        log_pass "Identity field path: Policies correctly use input.identity.spiffe_id"
    else
        log_fail "Identity field path: Policies do not use input.identity.spiffe_id"
    fi

    # Check for incorrect patterns
    if grep -r "input.spiffe_id" policies/rego/*.rego | grep -v "input.identity.spiffe_id" > /dev/null; then
        log_fail "Identity field path: Found incorrect pattern 'input.spiffe_id'"
    fi
}

# Test 9: Verify trust domain expectation
test_trust_domain_wiring() {
    log_info "Checking trust domain configuration..."

    # Check that policies expect agentmesh.io trust domain
    if grep -r "agentmesh.io" policies/rego/*.rego > /dev/null; then
        log_pass "Trust domain: Policies correctly expect agentmesh.io"
    else
        log_fail "Trust domain: Policies do not reference agentmesh.io"
    fi
}

# Test 10: Verify all attack patterns are wired
test_attack_patterns_wired() {
    log_info "Checking attack pattern coverage..."

    local patterns=("sql_injection" "path_traversal" "command_injection" "jailbreak" "data_exfiltration")
    local all_found=true

    for pattern in "${patterns[@]}"; do
        if grep -r "$pattern" policies/rego/*.rego > /dev/null; then
            log_pass "Attack pattern '$pattern' is defined in policies"
        else
            log_fail "Attack pattern '$pattern' is NOT defined in policies"
            all_found=false
        fi
    done
}

# Main test execution
main() {
    echo "========================================="
    echo "AgentMesh Smoke Tests"
    echo "========================================="
    echo ""

    # Build
    build_binaries
    echo ""

    # Start services
    start_mock_server
    start_agentmesh
    start_agentmesh_with_identity
    echo ""

    echo "Running smoke tests..."
    echo "========================================="
    echo ""

    # Static policy checks (don't require running services)
    test_identity_field_wiring
    test_trust_domain_wiring
    test_attack_patterns_wired
    echo ""

    # Dynamic request tests
    test_sql_injection
    test_path_traversal
    test_command_injection
    test_clean_request
    test_clean_request_with_identity
    test_jailbreak
    test_tool_poisoning
    test_data_exfiltration

    echo ""
    echo "========================================="
    echo "Results: ${GREEN}$PASSED passed${NC}, ${RED}$FAILED failed${NC}"
    echo "========================================="

    if [ $FAILED -gt 0 ]; then
        echo ""
        echo "AgentMesh log:"
        cat "$WORK_DIR/agentmesh.log"
        echo "AgentMesh (identity) log:"
        cat "$WORK_DIR/agentmesh_identity.log"
        echo "Mock server log:"
        cat "$WORK_DIR/mock_server.log"
        exit 1
    fi

    exit 0
}

main

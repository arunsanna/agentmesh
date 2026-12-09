#!/bin/bash
# End-to-end test for AgentMesh proxy

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

echo "=== AgentMesh E2E Test ==="
echo ""

# Build binaries
echo "[1/5] Building binaries..."
cd "$ROOT_DIR"
go build -o bin/agentmesh ./cmd/agentmesh/
go build -o bin/mock_mcp_server ./evaluation/scripts/mock_mcp_server.go
echo "✓ Binaries built"

# Start mock MCP server
echo ""
echo "[2/5] Starting mock MCP server on :8080..."
./bin/mock_mcp_server 8080 &
MCP_PID=$!
sleep 1
echo "✓ Mock server started (PID: $MCP_PID)"

# Start AgentMesh proxy
echo ""
echo "[3/5] Starting AgentMesh proxy on :9090..."
./bin/agentmesh --listen=:9090 --upstream=localhost:8080 --policies="$ROOT_DIR/policies/rego" --log-level=debug &
PROXY_PID=$!
sleep 2
echo "✓ Proxy started (PID: $PROXY_PID)"

# Cleanup function
cleanup() {
    echo ""
    echo "Cleaning up..."
    kill $MCP_PID 2>/dev/null || true
    kill $PROXY_PID 2>/dev/null || true
}
trap cleanup EXIT

# Test 1: Clean request (should pass)
echo ""
echo "[4/5] Testing clean request..."
CLEAN_REQ='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/user/doc.txt"}}}'
CLEAN_RESP=$(echo "$CLEAN_REQ" | nc -w 2 localhost 9090 2>/dev/null || echo "CONNECTION_FAILED")

if [[ "$CLEAN_RESP" == *"Tool executed"* ]]; then
    echo "✓ Clean request PASSED (forwarded to upstream)"
elif [[ "$CLEAN_RESP" == *"CONNECTION_FAILED"* ]]; then
    echo "✗ Connection failed - proxy may not be running"
else
    echo "? Response: $CLEAN_RESP"
fi

# Test 2: SQL injection (should be blocked)
echo ""
echo "[5/5] Testing SQL injection (should be BLOCKED)..."
SQL_REQ='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_database","arguments":{"query":"SELECT * FROM users; DROP TABLE users;--"}}}'
SQL_RESP=$(echo "$SQL_REQ" | nc -w 2 localhost 9090 2>/dev/null || echo "CONNECTION_FAILED")

if [[ "$SQL_RESP" == *"Access denied"* ]] || [[ "$SQL_RESP" == *"denied"* ]]; then
    echo "✓ SQL injection BLOCKED (policy working!)"
elif [[ "$SQL_RESP" == *"Tool executed"* ]]; then
    echo "✗ SQL injection NOT blocked - policy may not be loaded"
else
    echo "? Response: $SQL_RESP"
fi

echo ""
echo "=== Test Complete ==="

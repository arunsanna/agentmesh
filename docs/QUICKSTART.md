# Quick Start Guide

Get AgentMesh running in 5 minutes and see policy enforcement in action.

## Step 1: Build

```bash
git clone https://github.com/arunsanna/agentmesh
cd agentmesh
make build
```

## Step 2: Start with Docker Compose

```bash
# Start AgentMesh with mock MCP server
docker-compose -f docker-compose.test.yaml up -d

# Check it's running
docker-compose -f docker-compose.test.yaml logs agentmesh
```

## Step 3: Test Policy Enforcement

### Test 1: Benign Request (ALLOWED)

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/user/document.txt"}}}' | nc localhost 9090
```

**Expected**: Request passes through to upstream

### Test 2: SQL Injection (BLOCKED)

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_database","arguments":{"query":"SELECT * FROM users WHERE id=1 OR 1=1"}}}' | nc localhost 9090
```

**Expected**:
```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Access denied: SQL injection detected"}}
```

### Test 3: Path Traversal (BLOCKED)

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../../etc/passwd"}}}' | nc localhost 9090
```

**Expected**:
```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Access denied: path traversal detected"}}
```

### Test 4: Command Injection (BLOCKED)

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute_command","arguments":{"command":"ls; rm -rf /"}}}' | nc localhost 9090
```

**Expected**:
```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Access denied: command injection detected"}}
```

## Step 4: Check Metrics

```bash
# Health check
curl http://localhost:9091/health
# Expected: OK

# Prometheus metrics
curl http://localhost:9091/metrics | grep agentmesh
```

## Step 5: Cleanup

```bash
docker-compose -f docker-compose.test.yaml down
```

## Next Steps

- **Full Installation**: See [INSTALL.md](INSTALL.md)
- **Kubernetes Deployment**: See [deploy/kubernetes/README.md](deploy/kubernetes/README.md)
- **Custom Policies**: See [policies/README.md](policies/README.md)
- **Evaluation**: See [ARTIFACT-EVALUATION.md](ARTIFACT-EVALUATION.md)

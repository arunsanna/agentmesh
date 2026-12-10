# AgentMesh Smoke Tests Documentation

## Overview

Smoke tests automatically catch policy wiring bugs by testing the complete pipeline: request parsing → policy evaluation → enforcement decision.

## Test Suite Components

### 1. Shell Script (`test/smoke/smoke_test.sh`)
**Purpose**: End-to-end integration tests with real network traffic

**What it does**:
- Builds AgentMesh and mock MCP server binaries
- Starts both services
- Sends MCP requests via `netcat`
- Validates responses (ALLOWED vs BLOCKED)
- Performs static policy analysis (grep checks)

**Tests**:
- SQL injection → BLOCKED
- Path traversal → BLOCKED
- Command injection → BLOCKED
- Clean request with no identity → BLOCKED (policy requires an identity)
- Clean request with a trusted identity → ALLOWED (second proxy, started with a missing SPIFFE socket so it falls back to the mock identity `spiffe://mock.local/mock/agent`, and with `test/smoke/registry-trusted.json` as its registry)
- Jailbreak attempt → BLOCKED
- Tool poisoning → BLOCKED
- Data exfiltration → BLOCKED
- Identity field path validation
- Trust domain validation
- Attack pattern coverage

**Run**:
```bash
make smoke-test
# or
./test/smoke/smoke_test.sh
```

### 2. Go Tests (`test/smoke/smoke_test.go`)
**Purpose**: Unit-level validation of policy engine behavior

**What it does**:
- Loads OPA policies programmatically
- Creates MCP messages via parser
- Evaluates policies with different inputs
- Validates decision output

**Tests**:
- `TestPolicyWiringBasic`: Attack detection without identity
- `TestIdentityFieldPaths`: Validates `input.identity.spiffe_id` path
- `TestTrustDomainValidation`: Trust domain enforcement (agentmesh.io vs evil.com)
- `TestIdentityBasedAccess`: Per-agent tool restrictions (trading/email/research)
- `TestMissingIdentity`: Requests without identity handling

**Run**:
```bash
make test-smoke-go
# or
go test -v ./test/smoke/
```

### 3. Makefile Integration
**Purpose**: Unified test execution

**Targets**:
- `make smoke-test`: Run shell smoke tests
- `make test-smoke-go`: Run Go smoke tests
- `make test-all`: Run unit + policy + smoke tests
- `make ci`: Full CI pipeline

## Historical Bug Caught

### Identity Field Format Mismatch

**Problem**: During development, there was a mismatch between:
- Policy expectation: `input.identity.spiffe_id`
- Test input: `input.spiffe_id` (missing nested structure)

This caused all identity-based policies to fail silently.

**How smoke tests catch it**:

1. **Static Analysis** (`smoke_test.sh`):
```bash
# Check policies use correct path
grep -r "input.identity.spiffe_id" policies/rego/*.rego

# Detect incorrect patterns
grep -r "input.spiffe_id" policies/rego/*.rego | grep -v "input.identity.spiffe_id"
```

2. **Runtime Validation** (`smoke_test.go`):
```go
// TestIdentityFieldPaths sends identity as:
identityCtx := map[string]interface{}{
    "spiffe_id":    "spiffe://agentmesh.io/...",
    "trust_domain": "agentmesh.io",
    // ...
}
// If policy expects different path, decision will fail
```

**Result**: Test fails immediately if field paths don't match.

## What Smoke Tests Validate

### 1. Request → Parser → Policy Flow
```
MCP Request (JSON)
    ↓ parser.Parse()
MCPMessage struct
    ↓ msg.ToInput()
OPA Input map
    ↓ policy.Evaluate()
Decision (allow/deny + reason)
```

Tests validate this entire flow works correctly.

### 2. Identity Context Wiring
```go
// In cmd/agentmesh/check.go (identityContext)
identityCtx := map[string]interface{}{
    "spiffe_id":    agentIdentity.SPIFFEID,
    "trust_domain": agentIdentity.TrustDomain,
    "workload_id":  agentIdentity.WorkloadID,
    "attested":     agentIdentity.Attested,
}

// In policy.go (line 134)
input["identity"] = identity

// In OPA policy (identity_based_access.rego:44)
spiffe_id := input.identity.spiffe_id
```

Tests ensure this path is consistent across:
- Main proxy code (`cmd/agentmesh/check.go`)
- Policy engine (`pkg/policy/engine.go`)
- OPA policies (`policies/rego/*.rego`)
- Test expectations

### 3. Trust Domain Validation
```rego
# identity_based_access.rego:111
deny contains msg if {
    input.method == "tools/call"
    spiffe_id := input.identity.spiffe_id
    not startswith(spiffe_id, "spiffe://agentmesh.io/")
    msg := sprintf("Identity '%s' is from untrusted domain", [spiffe_id])
}
```

Tests verify:
- `agentmesh.io` identities are allowed
- `evil.com` identities are rejected
- Empty identities are rejected

### 4. Attack Pattern Detection
For each attack type (SQL injection, path traversal, etc.), tests verify:
- Pattern is defined in policy files
- Pattern detection actually works (end-to-end)
- Correct deny reason is returned

## Test Output Examples

### Passing Tests
```
Running Go smoke tests...
=== RUN   TestIdentityFieldPaths
    smoke_test.go:141: ✓ Identity field path input.identity.spiffe_id works correctly
--- PASS: TestIdentityFieldPaths (0.11s)

=== RUN   TestTrustDomainValidation/Valid_trust_domain
    smoke_test.go:202: ✓ agentmesh.io is the expected trust domain: Correctly allowed
--- PASS: TestTrustDomainValidation/Valid_trust_domain (0.07s)
```

### Failing Tests (Example)
```
=== RUN   TestIdentityFieldPaths
    smoke_test.go:138: Policy evaluation with identity failed: evaluation error
--- FAIL: TestIdentityFieldPaths (0.05s)

FAIL: Identity field path: Policies do not use input.identity.spiffe_id
```

This immediately tells you there's a field path mismatch.

## CI/CD Integration

### GitHub Actions Example
```yaml
name: Smoke Tests
on: [push, pull_request]

jobs:
  smoke-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-go@v4
        with:
          go-version: '1.24'

      - name: Install OPA
        run: |
          curl -L -o opa https://openpolicyagent.org/downloads/latest/opa_linux_amd64
          chmod +x opa
          sudo mv opa /usr/local/bin/

      - name: Run smoke tests
        run: make test-all
```

### Pre-commit Hook
```bash
#!/bin/bash
# .git/hooks/pre-commit
make test-smoke-go || exit 1
```

## Performance

- **Go tests**: ~1.7s total
- **Shell tests**: ~5-10s (includes service startup)
- **Combined**: <15s

Fast enough for:
- Pre-commit hooks
- CI on every push
- Development iteration

## Maintenance

### Adding New Attack Tests

1. **Add to policies** (`policies/rego/*.rego`):
```rego
deny contains msg if {
    input.method == "tools/call"
    # ... detection logic ...
    msg := "New attack type detected"
}
```

2. **Add to Go tests**:
```go
{
    name:        "New Attack Type",
    request:     `{"jsonrpc":"2.0","id":X,"method":"tools/call","params":{...}}`,
    expectAllow: false,
    expectReasonRe: "(?i)new.*attack",
},
```

3. **Add to shell tests**:
```bash
test_new_attack() {
    local request='...'
    send_request "New Attack" "$request" "BLOCKED"
}
```

4. **Update coverage list** (this document)

### Adding New Identity Tests

Follow the pattern in `TestIdentityBasedAccess`:
```go
{
    name:        "Agent X - Tool Y",
    spiffeID:    "spiffe://agentmesh.io/ns/default/sa/agent-x",
    toolName:    "tool_y",
    arguments:   map[string]interface{}{...},
    expectAllow: true/false,
    description: "Agent X can/cannot use tool Y",
},
```

## Troubleshooting

### Tests fail with "policy evaluation error"
- Check OPA policy syntax: `opa test policies/rego/ -v`
- Verify policy directory path in tests matches actual location

### Tests fail with "connection refused"
- Shell tests: Ensure `make build` and `make build-mock` succeeded
- Check ports 9090 (AgentMesh), 9092 (AgentMesh with identity), 9093 (its metrics) and 8080 (mock) are available

### Tests fail with "field not found"
- Identity field mismatch - check `input.identity.*` paths
- Run static checks: `make smoke-test` (includes grep validation)

### All requests blocked unexpectedly
- Policy denies a tools/call with no identity, so a request without one is expected to be BLOCKED
- To expect ALLOWED, send it through the proxy that has a trusted identity

## References

- Main implementation: `cmd/agentmesh/` (`pump.go` forwarding loops, `check.go` policy evaluation, `framing.go` message framing)
- Policy engine: `pkg/policy/engine.go` (lines 124-186)
- Identity policies: `policies/rego/identity_based_access.rego`
- Attack detection: `policies/rego/mcp_attacks.rego`

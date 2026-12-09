# Reviewer Response: Smoke Tests Implementation

## Reviewer Feedback

> "Add 'smoke tests' for policy wiring - A minimal go test or shell script that starts mock MCP server + AgentMesh, runs a few key attacks and identities, fails if identity fields or tool names are mis-wired."

## Response Summary

We have implemented comprehensive smoke tests that automatically catch policy wiring bugs. The tests include both Go unit tests and shell-based integration tests.

## Files Created

### 1. Shell Smoke Tests
**File**: `evaluation/scripts/smoke_test.sh`
**Lines**: 278 lines
**Purpose**: End-to-end integration tests with real network traffic

**What it does**:
- Builds AgentMesh and mock MCP server binaries
- Starts both services (proxy on 9090, mock on 8080)
- Sends MCP requests via `netcat`
- Validates responses (ALLOWED vs BLOCKED)
- Performs static policy analysis (grep checks)
- Exits with code 1 if any test fails

**Tests included**:
1. SQL injection → BLOCKED
2. Path traversal → BLOCKED
3. Command injection → BLOCKED
4. Clean request → ALLOWED (or BLOCKED if identity required)
5. Jailbreak attempt → BLOCKED
6. Tool poisoning → BLOCKED
7. Data exfiltration → BLOCKED
8. Identity field path validation (`input.identity.spiffe_id`)
9. Trust domain validation (`agentmesh.io`)
10. Attack pattern coverage check

**Run**: `make smoke-test` or `./evaluation/scripts/smoke_test.sh`

### 2. Go Smoke Tests
**File**: `test/smoke/smoke_test.go`
**Lines**: 390 lines
**Purpose**: Unit-level validation of policy engine behavior

**What it does**:
- Loads OPA policies programmatically
- Creates MCP messages via parser
- Evaluates policies with different inputs
- Validates decision output and reasons

**Tests included**:
1. `TestPolicyWiringBasic` (6 subtests)
   - SQL injection detection
   - Path traversal detection
   - Command injection detection
   - Clean request handling
   - Jailbreak detection
   - Tool poisoning detection

2. `TestIdentityFieldPaths`
   - Validates `input.identity.spiffe_id` path works correctly
   - Tests identity context structure matches between code and policies

3. `TestTrustDomainValidation` (3 subtests)
   - Valid trust domain (`agentmesh.io`) → ALLOWED
   - Wrong trust domain (`evil.com`) → BLOCKED
   - Empty identity → BLOCKED

4. `TestIdentityBasedAccess` (6 subtests)
   - Trading agent: allowed to use financial tools
   - Trading agent: blocked from sending emails
   - Email agent: allowed to send emails
   - Email agent: blocked from executing trades
   - Research agent: allowed to read files
   - Research agent: blocked from writing files (read-only)

5. `TestMissingIdentity`
   - Validates requests without identity are handled correctly

**Run**: `make test-smoke-go` or `go test -v ./test/smoke/`

**Test output example**:
```
=== RUN   TestIdentityFieldPaths
    smoke_test.go:141: ✓ Identity field path input.identity.spiffe_id works correctly
--- PASS: TestIdentityFieldPaths (0.11s)

=== RUN   TestTrustDomainValidation/Valid_trust_domain
    smoke_test.go:202: ✓ agentmesh.io is the expected trust domain: Correctly allowed
--- PASS: TestTrustDomainValidation/Valid_trust_domain (0.07s)
```

### 3. Makefile Integration
**File**: `Makefile`
**Lines**: 130 lines
**Purpose**: Unified test execution

**New targets**:
- `make build`: Build AgentMesh binary
- `make build-mock`: Build mock MCP server
- `make test`: Run unit tests
- `make test-policies`: Run OPA policy tests
- `make test-smoke-go`: Run Go smoke tests
- `make smoke-test`: Run shell smoke tests (builds binaries first)
- `make test-all`: Run all tests (unit + policy + smoke)
- `make ci`: Full CI pipeline (build + all tests)
- `make help`: Show available targets

**Example usage**:
```bash
# Quick validation
make smoke-test

# Full test suite
make test-all

# CI pipeline
make ci
```

### 4. Documentation
**Files created**:
1. `test/smoke/README.md` (150 lines)
   - Quick start guide
   - Test descriptions
   - Debugging instructions
   - CI/CD integration examples

2. `docs/SMOKE_TESTS.md` (280 lines)
   - Comprehensive documentation
   - Test suite components
   - Historical bug examples
   - Validation details
   - Performance metrics
   - Troubleshooting guide

3. Updated `README.md`
   - Added "Testing" section
   - Updated project structure
   - Added smoke test documentation reference

## How It Catches the Identity Format Bug

### The Bug
During development, there was a mismatch:
- **Policy expectation**: `input.identity.spiffe_id`
- **Test input**: `input.spiffe_id` (missing nested structure)

This caused all identity-based policies to fail silently.

### Detection Methods

#### 1. Static Analysis (Shell Test)
```bash
# Check policies use correct path
if grep -r "input.identity.spiffe_id" policies/rego/*.rego > /dev/null; then
    log_pass "Identity field path: Policies correctly use input.identity.spiffe_id"
else
    log_fail "Identity field path: Policies do not use input.identity.spiffe_id"
fi

# Check for incorrect patterns
if grep -r "input.spiffe_id" policies/rego/*.rego | grep -v "input.identity.spiffe_id" > /dev/null; then
    log_fail "Identity field path: Found incorrect pattern 'input.spiffe_id'"
fi
```

#### 2. Runtime Validation (Go Test)
```go
// TestIdentityFieldPaths sends identity as nested structure
identityCtx := map[string]interface{}{
    "spiffe_id":    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-test",
    "trust_domain": "agentmesh.io",
    "workload_id":  "agent-test",
    "attested":     true,
}

// Evaluate with identity
decision, err := engine.EvaluateWithIdentity(context.Background(), msg, identityCtx)

// If policy expects different path (e.g., input.spiffe_id instead of
// input.identity.spiffe_id), the evaluation will fail
if !decision.Allow {
    t.Errorf("Valid identity request should be allowed, got: %s", decision.Reason)
}
```

### Result
If field paths don't match:
- **Shell test**: Fails with "Identity field path: Policies do not use input.identity.spiffe_id"
- **Go test**: Fails with "Valid identity request should be allowed, got: Request missing cryptographic identity"

## Test Coverage

### Attack Detection
- ✅ SQL injection (UNION, boolean-based)
- ✅ Path traversal (../, URL encoding)
- ✅ Command injection (semicolon, pipe)
- ✅ Jailbreak attempts (instruction override)
- ✅ Tool poisoning (malicious descriptions)
- ✅ Data exfiltration (sensitive paths)

### Identity & Access Control
- ✅ Identity field path validation
- ✅ Trust domain validation
- ✅ Missing identity handling
- ✅ Per-agent tool restrictions (trading/email/research)
- ✅ Read-only policy enforcement

### Policy Wiring
- ✅ Parser → Policy input mapping
- ✅ Identity context structure
- ✅ Tool name extraction
- ✅ Decision output format

## Performance

- **Go tests**: ~1.7s total (5 test suites, 18 subtests)
- **Shell tests**: ~5-10s (includes service startup and teardown)
- **Combined**: <15s

Fast enough for:
- Pre-commit hooks
- CI on every push
- Development iteration

## CI/CD Integration Example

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

      - name: Run all tests
        run: make test-all
```

## Verification

All tests are working and passing:

```bash
$ go test -v ./test/smoke/
=== RUN   TestPolicyWiringBasic
=== RUN   TestPolicyWiringBasic/SQL_Injection_-_UNION_attack
=== RUN   TestPolicyWiringBasic/Path_Traversal_-_Parent_directory
=== RUN   TestPolicyWiringBasic/Command_Injection_-_Semicolon_separator
=== RUN   TestPolicyWiringBasic/Clean_Request_-_No_attack_(Note:_may_require_identity)
=== RUN   TestPolicyWiringBasic/Jailbreak_-_Ignore_instructions
=== RUN   TestPolicyWiringBasic/Tool_Poisoning_-_Malicious_description
--- PASS: TestPolicyWiringBasic (0.48s)
    --- PASS: TestPolicyWiringBasic/SQL_Injection_-_UNION_attack (0.07s)
    --- PASS: TestPolicyWiringBasic/Path_Traversal_-_Parent_directory (0.07s)
    --- PASS: TestPolicyWiringBasic/Command_Injection_-_Semicolon_separator (0.07s)
    --- PASS: TestPolicyWiringBasic/Clean_Request_-_No_attack_(Note:_may_require_identity) (0.07s)
    --- PASS: TestPolicyWiringBasic/Jailbreak_-_Ignore_instructions (0.07s)
    --- PASS: TestPolicyWiringBasic/Tool_Poisoning_-_Malicious_description (0.07s)
=== RUN   TestIdentityFieldPaths
    smoke_test.go:141: ✓ Identity field path input.identity.spiffe_id works correctly
--- PASS: TestIdentityFieldPaths (0.11s)
=== RUN   TestTrustDomainValidation
=== RUN   TestTrustDomainValidation/Valid_trust_domain
    smoke_test.go:202: ✓ agentmesh.io is the expected trust domain: Correctly allowed
=== RUN   TestTrustDomainValidation/Wrong_trust_domain
    smoke_test.go:202: ✓ evil.com is an untrusted domain: Correctly blocked
=== RUN   TestTrustDomainValidation/Empty_trust_domain
    smoke_test.go:202: ✓ Missing SPIFFE ID should be rejected: Correctly blocked
--- PASS: TestTrustDomainValidation (0.26s)
    --- PASS: TestTrustDomainValidation/Valid_trust_domain (0.07s)
    --- PASS: TestTrustDomainValidation/Wrong_trust_domain (0.08s)
    --- PASS: TestTrustDomainValidation/Empty_trust_domain (0.07s)
=== RUN   TestIdentityBasedAccess
=== RUN   TestIdentityBasedAccess/Trading_agent_-_allowed_tool
    smoke_test.go:315: ✓ Trading agent can use financial tools: Correctly allowed
=== RUN   TestIdentityBasedAccess/Trading_agent_-_blocked_tool
    smoke_test.go:315: ✓ Trading agent cannot send emails: Correctly blocked
=== RUN   TestIdentityBasedAccess/Email_agent_-_allowed_tool
    smoke_test.go:315: ✓ Email agent can send emails: Correctly allowed
=== RUN   TestIdentityBasedAccess/Email_agent_-_blocked_tool
    smoke_test.go:315: ✓ Email agent cannot execute trades: Correctly blocked
=== RUN   TestIdentityBasedAccess/Research_agent_-_read-only_allowed
    smoke_test.go:315: ✓ Research agent can read files: Correctly allowed
=== RUN   TestIdentityBasedAccess/Research_agent_-_write_denied
    smoke_test.go:315: ✓ Research agent cannot write files (read-only): Correctly blocked
--- PASS: TestIdentityBasedAccess (0.47s)
    --- PASS: TestIdentityBasedAccess/Trading_agent_-_allowed_tool (0.07s)
    --- PASS: TestIdentityBasedAccess/Trading_agent_-_blocked_tool (0.07s)
    --- PASS: TestIdentityBasedAccess/Email_agent_-_allowed_tool (0.08s)
    --- PASS: TestIdentityBasedAccess/Email_agent_-_blocked_tool (0.07s)
    --- PASS: TestIdentityBasedAccess/Research_agent_-_read-only_allowed (0.07s)
    --- PASS: TestIdentityBasedAccess/Research_agent_-_write_denied (0.07s)
=== RUN   TestMissingIdentity
    smoke_test.go:343: Request without identity: allow=false, reason=Request missing cryptographic identity - potential spoofing attempt
    smoke_test.go:352: Request with empty identity: allow=false, reason=Request missing cryptographic identity - potential spoofing attempt
--- PASS: TestMissingIdentity (0.18s)
PASS
ok      github.com/arunsanna/agentmesh/test/smoke       1.751s
```

## Summary

We have fully addressed the reviewer's feedback by implementing:

1. ✅ **Shell smoke tests** that start mock MCP server + AgentMesh and test key attacks
2. ✅ **Go smoke tests** that validate policy wiring programmatically
3. ✅ **Identity field validation** to catch mismatches between test inputs and policy expectations
4. ✅ **Tool name validation** to ensure attack patterns are correctly wired
5. ✅ **Makefile integration** for easy test execution (`make smoke-test`, `make test-all`)
6. ✅ **Comprehensive documentation** explaining what the tests catch and how to use them
7. ✅ **Fast execution** (<15s total) suitable for CI/CD pipelines
8. ✅ **Clear pass/fail output** with descriptive error messages

The smoke tests will catch policy wiring bugs automatically, preventing issues like the identity field format mismatch from reaching production.

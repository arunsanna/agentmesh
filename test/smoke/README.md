# AgentMesh Smoke Tests

Smoke tests that validate policy wiring and catch common bugs automatically.

## Purpose

These tests catch policy wiring bugs by:
1. Testing end-to-end flow: request → parser → policy → decision
2. Validating identity field paths match between code and policies
3. Verifying attack patterns are correctly detected
4. Ensuring trust domain validation works correctly

## Tests Included

### Go Tests (`smoke_test.go`)
- **TestPolicyWiringBasic**: Basic attack detection (SQL injection, path traversal, command injection, jailbreak, tool poisoning)
- **TestIdentityFieldPaths**: Validates `input.identity.spiffe_id` path is correct
- **TestTrustDomainValidation**: Verifies `agentmesh.io` trust domain enforcement
- **TestIdentityBasedAccess**: Per-agent tool restrictions (trading/email/research agents)
- **TestMissingIdentity**: Validates requests without identity are handled correctly

### Shell Tests (`smoke_test.sh`)
- Starts AgentMesh + mock MCP server
- Sends real MCP requests via netcat
- Tests:
  - SQL injection → BLOCKED
  - Path traversal → BLOCKED
  - Command injection → BLOCKED
  - Clean request with no identity → BLOCKED (policy requires an identity)
  - Clean request through a second proxy with a trusted identity → ALLOWED
  - Jailbreak attempt → BLOCKED
  - Tool poisoning → BLOCKED
  - Data exfiltration → BLOCKED
- The trusted-identity case starts a second proxy with `--spiffe-socket` pointing at a socket that does not exist and `--registry test/smoke/registry-trusted.json`. After the SPIFFE fallback wait (about 10 seconds) the proxy uses the mock identity `spiffe://mock.local/mock/agent`, which the fixture trusts and allows `read_file`. The script retries the request until it is allowed or the wait budget runs out.
- Static policy checks:
  - Identity field path (`input.identity.spiffe_id`)
  - Trust domain (`agentmesh.io`)
  - Attack pattern coverage

## Running Tests

### Quick Start
Run these in a container, not on your machine; see [docs/DEVELOPMENT.md](../../docs/DEVELOPMENT.md). The shell script needs `netcat` and `curl` in the container.
```bash
# Run all tests (recommended)
make test-all

# Run only smoke tests (shell)
make smoke-test

# Run only Go smoke tests
make test-smoke-go
```

### Individual Tests
```bash
# Go tests
go test -v ./test/smoke/

# Shell tests (builds the binaries, then runs the script)
make smoke-test
```

## What These Tests Catch

### Identity Format Mismatch (Historical Bug)
**Problem**: Policies expected `input.identity.spiffe_id` but tests used `input.spiffe_id`

**Caught by**:
- `TestIdentityFieldPaths`: Validates correct path
- `smoke_test.sh`: Greps policies for correct pattern

**Detection**:
```bash
# Shell test checks
grep -r "input.identity.spiffe_id" policies/rego/*.rego
grep -r "input.spiffe_id" policies/rego/*.rego | grep -v "input.identity.spiffe_id"
```

### Wrong Trust Domain
**Problem**: Policies expect `agentmesh.io` but test uses `example.com`

**Caught by**:
- `TestTrustDomainValidation`: Tests valid/invalid domains
- `smoke_test.sh`: Verifies trust domain in policies

### Missing Attack Patterns
**Problem**: Policy file exists but specific attack not detected

**Caught by**:
- `TestPolicyWiringBasic`: End-to-end test of each attack
- `smoke_test.sh`: Checks pattern coverage

### Per-Agent Access Control
**Problem**: Trading agent can send emails (should be blocked)

**Caught by**:
- `TestIdentityBasedAccess`: Validates tool allowlists/blocklists

## Exit Codes

Both test suites exit with:
- `0`: All tests passed
- `1`: One or more tests failed

## Debugging Failed Tests

### Shell Tests
```bash
# On failure the script prints the proxy and mock server logs before it
# removes its temp directory

# Re-run just the shell tests
make smoke-test
```

### Go Tests
```bash
# Run with verbose output
go test -v ./test/smoke/

# Run specific test
go test -v -run TestIdentityFieldPaths ./test/smoke/

# Run with debug logging
go test -v -run . ./test/smoke/ 2>&1 | grep -A 5 FAIL
```

## Integration with CI/CD

Run `make smoke-test` (shell) and `make test-smoke-go` (Go) in a container that has Go, `netcat` and `curl`.

## Test Coverage

Current coverage:
- ✓ SQL injection detection
- ✓ Path traversal detection
- ✓ Command injection detection
- ✓ Jailbreak detection
- ✓ Tool poisoning detection
- ✓ Data exfiltration detection
- ✓ Identity field path validation
- ✓ Trust domain validation
- ✓ Per-agent access control

## Future Enhancements

- [ ] Test with real SPIFFE workload API
- [ ] Test policy hot-reload
- [ ] Test response inspection policies
- [ ] Test metrics collection

# OPA Policy Library

This directory contains Open Policy Agent (OPA) policies for MCP tool authorization.

## Policy Files

| Policy | Description | Attack Types |
|--------|-------------|--------------|
| `sql_injection.rego` | SQL injection detection | UNION, boolean-based, time-based, stacked |
| `command_injection.rego` | Shell command injection | Metacharacters, dangerous commands |
| `path_traversal.rego` | Path traversal detection | `../`, URL encoding, null bytes |
| `data_exfiltration.rego` | Data theft prevention | API keys, passwords, webhooks |
| `jailbreak_detection.rego` | Prompt injection patterns | Role override, instruction injection |
| `ssrf_detection.rego` | Server-side request forgery | Internal IPs, cloud metadata |
| `xxe_detection.rego` | XML external entities | DOCTYPE, ENTITY, file:// |
| `identity_based_access.rego` | SPIFFE-based authorization | Per-agent tool restrictions |
| `mcp_attacks.rego` | MCP-specific attacks | Tool poisoning, schema bypass |
| `tool_allowlist.rego` | Tool whitelist | Unknown tool blocking |
| `response_filtering.rego` | Response data filtering | PII, secrets, system files |

## Policy Statistics

- **Total Files**: 12
- **Lines of Code**: 1,688
- **Detection Rate**: 93% (curated attacks)

## Usage

### With AgentMesh Binary

```bash
./agentmesh --policies=./policies/rego
```

### With Docker

```bash
docker run -v $(pwd)/policies/rego:/policies agentmesh:latest --policies=/policies
```

### With Kubernetes

```bash
kubectl create configmap agentmesh-policies --from-file=policies/rego/
```

## Policy Structure

Each policy follows this structure:

```rego
package agentmesh.authz

import rego.v1

# Main detection rule
detect_[attack_type] if {
    input.method == "tools/call"
    # Detection logic
}

# Deny rule
deny contains reason if {
    detect_[attack_type]
    reason := "[attack type] detected"
}
```

## Input Format

Policies receive MCP JSON-RPC requests as input:

```json
{
  "method": "tools/call",
  "params": {
    "name": "tool_name",
    "arguments": {
      "arg1": "value1"
    }
  },
  "identity": {
    "spiffe_id": "spiffe://agentmesh.io/agent/trading-agent",
    "trust_domain": "agentmesh.io"
  }
}
```

## Testing Policies

```bash
# Run OPA unit tests
make test-policies

# Or manually
opa test policies/rego/ -v
```

## Adding New Policies

1. Create `policies/rego/[attack_type].rego`
2. Define `detect_[attack_type]` rule
3. Add `deny` rule with reason
4. Include unit tests in same file
5. Run `make test-policies`

## Hot Reload

Policies support hot-reload via file watching:

```bash
./agentmesh --watch-policies=true
```

Changes to `.rego` files are applied within 500ms without restart.

## Known Gaps

See [docs/FAILURE-ANALYSIS.md](../docs/FAILURE-ANALYSIS.md) for documented bypass cases:

- Unicode fullwidth characters
- CONCAT-based SQL functions
- Symlink path bypasses

These require defense-in-depth (parameterized queries, realpath canonicalization).

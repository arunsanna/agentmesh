# OPA Policy Library

This directory holds the Open Policy Agent (OPA) policies the proxy evaluates for every MCP message. Per-agent tool rules are data, not policy source; see [docs/ADMIN-CONSOLE.md](../docs/ADMIN-CONSOLE.md).

## Policy files (`rego/`)

| Policy | What it covers |
|--------|----------------|
| `main.rego` | Combines the `deny` rules from all other files into the allow/deny decision |
| `mcp_methods.rego` | Which MCP methods are allowed, with method-specific rules (including the standard handshake) |
| `tool_allowlist.rego` | Global tool allowlist; blocks unknown tools |
| `identity_based_access.rego` | SPIFFE-based authorization from the agent registry (`data.agentmesh_registry`) |
| `sql_injection.rego` | SQL injection patterns in tool arguments |
| `command_injection.rego` | Shell metacharacters and dangerous commands |
| `path_traversal.rego` | Path traversal in file arguments |
| `data_exfiltration.rego` | Secrets and suspicious external destinations |
| `jailbreak_detection.rego` | Prompt injection, role escalation and instruction override |
| `agentic_attacks.rego` | Agent-specific injection and manipulation patterns |
| `policy_puppetry.rego` | Fake policy or configuration objects used to bypass restrictions |
| `confused_deputy.rego` | Privilege escalation, impersonation and token theft attempts |
| `ssrf_detection.rego` | Requests to internal addresses and cloud metadata |
| `xxe_detection.rego` | XML external entity patterns |
| `web_attacks.rego` | SSRF, XXE, CSRF and similar web attacks |
| `mcp_attacks.rego`, `mcp_specific.rego` | MCP-specific attacks such as tool poisoning and tool shadowing |
| `response_filtering.rego`, `response_inspection.rego` | Checks on upstream responses (method `response/inspect`) for sensitive data and size |
| `encoding_utils.rego` | Helper functions that decode base64, URL and hex encodings |

Each `*_test.rego` file holds the OPA tests for the policy of the same name.

## Usage

The proxy loads every `.rego` file in the directory given by `--policies`:

```bash
agentmesh --policies=./policies/rego
```

In the container image the policies are at `/policies/rego`. To use your own, mount a directory and point `--policies` at it. On Kubernetes, put them in a ConfigMap:

```bash
kubectl create configmap agentmesh-policies --from-file=policies/rego/
```

## Policy structure

Detection policies are in `package agentmesh.authz` and add `deny` rules; `main.rego` turns the set of denies into the decision.

```rego
package agentmesh.authz

import rego.v1

deny contains msg if {
    input.method == "tools/call"
    # detection logic
    msg := "[attack type] detected"
}
```

## Input format

Requests and notifications are evaluated with their MCP fields and, when the proxy has an identity for the caller, an `identity` object:

```json
{
  "method": "tools/call",
  "params": { "name": "tool_name", "arguments": { "arg1": "value1" } },
  "tool": { "name": "tool_name", "arguments": { "arg1": "value1" } },
  "identity": {
    "spiffe_id": "spiffe://agentmesh.io/ns/default/sa/agent-x",
    "trust_domain": "agentmesh.io",
    "workload_id": "ns/default/sa/agent-x",
    "attested": true
  }
}
```

Upstream responses are evaluated with `method` set to `response/inspect` and the `result` or `error`. They carry no `identity`.

## Testing policies

Run the OPA tests in a container (see [docs/DEVELOPMENT.md](../docs/DEVELOPMENT.md)); the target is `opa test policies/rego`. Some Go tests also load this directory.

## Adding a policy

See [CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-policy).

## Hot reload

With `--watch-policies=true` (the default) the proxy watches the policy directory and reloads after changes settle (a 500 ms debounce in `pkg/policy/engine.go`).

## Known gaps

Documented bypass cases include Unicode fullwidth characters, CONCAT-based SQL functions and symlink path bypasses. Pattern-based policies have finite coverage; see the [threat model](../docs/THREAT-MODEL.md).

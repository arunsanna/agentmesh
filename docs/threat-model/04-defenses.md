## 4. Defenses Provided

### 4.1 Policy Enforcement (OPA)

| Policy File                  | Lines of Code | Attack Categories |
| ---------------------------- | ------------- | -------------------------------------------------------- |
| `sql_injection.rego`         | 195           | UNION, boolean-based, time-based, stacked queries |
| `command_injection.rego`     | 198           | Shell metacharacters, dangerous commands, sandbox escape |
| `path_traversal.rego`        | 146           | `../`, URL encoding, null bytes |
| `data_exfiltration.rego`     | 162           | API keys, passwords, webhooks |
| `jailbreak_detection.rego`   | 178           | Role override, instruction injection, encoding |
| `ssrf_detection.rego`        | 134           | Internal IPs, cloud metadata, dangerous schemes |
| `xxe_detection.rego`         | 124           | DOCTYPE, ENTITY, file:// protocol |
| `identity_based_access.rego` | 98            | SPIFFE-based tool restrictions |
| `mcp_attacks.rego`           | 156           | Tool poisoning, schema bypass, tool shadowing |
| **Total**                    | **1,688 LOC** | **25+ categories** |

**Key Property**:

- **Immune to prompt injection**: OPA policies are deterministic code, cannot be "convinced" to allow attacks

### 4.2 SPIFFE Identity Binding

- **Workload Identity**: Every agent Pod gets unique SPIFFE ID (e.g., `spiffe://example.org/ns/default/sa/agent-1`)
- **User Attestation**: JWT-SVID includes `user_id` claim for user-to-agent delegation
- **Tool Authorization**: `identity_based_access.rego` maps identities to allowed tools
- **Rotation**: SVIDs rotate automatically (default 1-hour TTL)

### 4.3 Kubernetes NetworkPolicy Isolation

- **Pod-to-Pod**: Each agent sidecar enforces egress rules at the network layer
- **Namespace Isolation**: Agents cannot reach services in other namespaces (unless explicitly allowed)
- **External Egress**: Blocks private IPs (RFC 1918, RFC 4193) via `ssrf_detection.rego` + NetworkPolicy

**Blast Radius**: Sidecar architecture ensures one compromised agent cannot affect others

### 4.4 Observability & Monitoring

- **Prometheus Metrics**: `agentmesh_policy_denials_total{policy="sql_injection"}` for alerting
- **OpenTelemetry Tracing**: Distributed traces for forensic analysis of attack chains
- **Structured Logging**: JSON logs with `attack_type`, `tool_name`, `policy_name` fields

---


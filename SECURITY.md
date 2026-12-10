# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.3.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in AgentMesh, please report it responsibly.

### Reporting Process

1. **Do NOT** open a public GitHub issue for security vulnerabilities
2. Report it privately, either through [GitHub private vulnerability reporting](https://github.com/arunsanna/agentmesh/security/advisories/new) or by email to **arun.sanna@ieee.org**. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact assessment
   - Any suggested fixes (optional)

### What to Expect

- **Acknowledgment**: Within 48 hours
- **Initial Assessment**: Within 7 days
- **Resolution Timeline**: Depends on severity
  - Critical: 24-72 hours
  - High: 7 days
  - Medium: 14 days
  - Low: 30 days

### Disclosure Policy

- We practice coordinated disclosure
- We will credit reporters in release notes (unless anonymity requested)
- We will not take legal action against good-faith security researchers
- AgentMesh is a volunteer-run open source project. It does not run a bug bounty programme and offers no payment for reports.

## Security Considerations

### Threat Model

AgentMesh is designed to protect against:

- SQL injection in MCP tool arguments
- Command injection attacks
- Path traversal attacks
- SSRF and XXE attacks
- Prompt injection/jailbreak payloads

### Known Limitations

AgentMesh does **NOT** protect against:

1. Semantic misuse of allowed tools
2. Extremely obfuscated payloads (multi-layer encoding)
3. Novel zero-day attack patterns
4. Policy-aware adversaries with direct policy access
5. Denial of service attacks

See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for the full threat model.

### Best Practices

1. **Fail-Closed**: Use `--mtls` (and `--require-spiffe` where you rely on SPIFFE identity) in production
2. **Defense-in-Depth**: Combine with LLM guardrails
3. **Policy Updates**: Regularly update Rego policies
4. **Monitoring**: Enable Prometheus metrics and alerting
5. **Network Isolation**: Use Kubernetes NetworkPolicies

## Security Features

| Feature              | Purpose                                   |
| -------------------- | ----------------------------------------- |
| SPIFFE Identity      | Cryptographic workload authentication     |
| OPA Policies         | Declarative, auditable access control     |
| Request Timeout      | Slowloris DoS protection                  |
| Fail-Closed Mode     | Deny by default when policies unavailable |
| Metrics Sanitization | Prevents cardinality explosion attacks    |

## Caller authentication

By default the proxy cannot tell callers apart: policy sees the proxy's own identity. With `--mtls` the listener requires mutual TLS and the caller's identity comes from its client certificate.

- **Identity**: the certificate must carry exactly one URI SAN, a valid SPIFFE ID. That ID (with its trust domain and workload id, attested) is what policy receives with every request and notification on the connection, so each agent is matched against its own rule in the registry. Response checks (method `response/inspect`) do not receive the caller identity. The user binding lookup, gateway agent tracking and log lines use it too.
- **Trust**: the server certificate and the client trust bundle come from the SPIFFE Workload API (`--spiffe-socket`) or from files (`--mtls-cert-file`, `--mtls-key-file`, `--mtls-client-ca-file`). `--mtls-trust-domain` limits callers to one trust domain.
- **Refusal**: a client with no certificate, a certificate from an untrusted authority, one without exactly one SPIFFE URI SAN, or one from another trust domain is refused at the handshake. Nothing it sends reaches policy or the upstream. The refusal is logged without certificate contents and counted in `agentmesh_mtls_refused_total`.
- **Gateway mode** refuses to start unless `--mtls` is set or `--insecure-no-mtls` is given; the latter logs a warning and leaves callers unauthenticated.
- Mutual TLS is off by default; with it off the listener is plain TCP as before. Certificate files are loaded once, so rotate them by restarting the proxy.

## How the proxy treats messages

- **Framing**: the proxy reads one complete JSON object or array at a time, in both directions, so message boundaries do not depend on TCP reads. A message larger than `--max-message-size` is rejected, and the connection is closed because the stream cannot be resynchronized.
- **Client messages**: every message that parses is evaluated by the policy engine before it is forwarded, whatever its method, with the identity context attached (responses are the exception; see Responses below). A deny or an evaluation error blocks it. A denied request gets a JSON-RPC error carrying its id; a denied notification (no id) gets no reply.
- **Strict checks**: policy must see what the receiving side will read, so before evaluation a message is rejected if any object in it repeats a key, if a top-level key is not exactly `jsonrpc`, `id`, `method`, `params`, `result` or `error`, or if the params of `tools/call`, `prompts/get`, `resources/read` or `sampling/createMessage` hold a key that differs only in letter case from a field the parser reads (for example `NAME`). A message with a method together with `result` or `error` is rejected in both directions.
- **Rejected input**: a message the parser rejects (invalid JSON, wrong JSON-RPC version, bad method, invalid `tools/call` params, a batch array, or a failed strict check) is never forwarded. The client gets a JSON-RPC error with id null, and the event is logged and counted in `agentmesh_messages_rejected_total`.
- **Responses**: a message with no method and a `result` or `error` is a response, from either side (for example a client's reply to a server request). It is evaluated with method `response/inspect`, without the caller identity, and forwarded only if allowed. A message with neither a method nor `result`/`error` is rejected.
- **Upstream messages**: responses are evaluated with method `response/inspect`. A blocked response is replaced by a JSON-RPC error that carries the original response id. Requests and notifications the upstream sends are evaluated like client messages. An upstream message that cannot be parsed is not forwarded.
- **Connections**: each client connection has its own upstream connection, which is never shared or reused. Both directions are closed before the connection ends.

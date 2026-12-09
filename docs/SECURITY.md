# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in AgentMesh, please report it responsibly.

### Reporting Process

1. **Do NOT** open a public GitHub issue for security vulnerabilities
2. Email the maintainer at **arun.sanna@ieee.org** with:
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

See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for full threat model.

### Best Practices

1. **Fail-Closed**: Use `--require-spiffe` in production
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

# AgentMesh

**Infrastructure-Layer Attack Surface Reduction for MCP-Based AI Agents**

## Research Question

> **RQ**: Can MCP-native infrastructure-layer enforcement significantly reduce attack surface when LLM alignment fails?

This question addresses a critical gap in AI agent security: LLM-based guardrails can be bypassed through jailbreaking, and susceptibility varies widely across models. Infrastructure-layer enforcement provides a deterministic fallback that is **immune to prompt injection** - policy decisions are made by code, not convinced by prompts.

## Key Idea

OPA policies are deterministic code, not prompts, so they cannot be socially engineered. When LLM alignment fails, the infrastructure layer still makes consistent, auditable allow/deny decisions on every MCP tool call, independent of the model that produced it.

Measured results are not reported in this README. See [Evaluation](#evaluation) for the datasets, scripts and raw results in this repository.

---

## Overview

AgentMesh is a per-agent sidecar proxy that intercepts Model Context Protocol (MCP) JSON-RPC traffic and enforces security policies using Open Policy Agent (OPA). It provides model-agnostic security guarantees that hold even when LLM alignment fails (jailbreaks).

**Why MCP?** The Model Context Protocol has become the de-facto standard for AI agent tool integration since its announcement by Anthropic (Nov 2024) and adoption by OpenAI (Mar 2025). With 2,000+ server implementations, support from major providers (Anthropic, OpenAI, Google DeepMind), and enterprise adoption (GitHub, Block, Apollo), MCP represents the industry's convergence on a standard agent protocol. However, security research found 100% of internet-exposed MCP servers lacking authentication, highlighting the urgent need for infrastructure-layer security frameworks like AgentMesh. See [docs/MCP-ADOPTION-ANALYSIS.md](docs/MCP-ADOPTION-ANALYSIS.md) for detailed adoption analysis.

## Key Features

- **MCP Protocol Interception**: Parses JSON-RPC `tools/call` requests at the infrastructure layer
- **OPA Policy Engine**: Declarative Rego policies for attack detection (SQL injection, path traversal, command injection, jailbreak patterns, data exfiltration)
- **Policy Hot-Reload**: File-watching with debouncing for zero-downtime policy updates
- **SPIFFE/SPIRE Identity**: Workload identity with user-to-agent binding for attenuated delegation
- **Observability**: Prometheus metrics, OpenTelemetry tracing, structured logging
- **Kubernetes-Native**: Helm charts for sidecar deployment

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                  Kubernetes Pod                              │
│  ┌─────────────────┐    ┌─────────────────────────────────┐ │
│  │   Agent         │    │      AgentMesh Sidecar          │ │
│  │   Container     │───▶│  ┌───────────┐  ┌────────────┐  │ │
│  │  (Claude, GPT,  │    │  │ MCP       │  │ OPA        │  │ │
│  │   Gemini, etc)  │    │  │ Parser    │──│ Engine     │  │ │
│  └─────────────────┘    │  └───────────┘  └────────────┘  │ │
│                         │  ┌───────────┐  ┌────────────┐  │ │
│                         │  │ SPIFFE    │  │ Metrics    │  │ │
│                         │  │ Identity  │  │ /OTEL      │  │ │
│                         │  └───────────┘  └────────────┘  │ │
│                         └─────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### Docker Compose (Development)

```bash
# Build and run with mock MCP server
docker-compose -f docker/docker-compose.test.yaml up -d

# Test policy enforcement
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute_command","arguments":{"command":"cat /etc/passwd"}}}' | nc localhost 9090

# Expected: Access denied (path traversal detected)
```

### Kubernetes (Production)

```bash
# Install with Helm
helm install agentmesh deploy/helm/agentmesh \
  --set mode=sidecar \
  --set proxy.listenPort=9090

# Apply custom policies
kubectl create configmap agentmesh-policies --from-file=policies/rego/
```

## Security Model

**Threat Model**: See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for detailed adversary assumptions, trust boundaries, attack surface analysis, and security properties.

**Key Security Properties**:
- **Attack Surface Reduction**: deterministic policies block malicious tool calls even when the LLM has been jailbroken (without the policy layer, those calls execute)
- **Immune to Prompt Injection**: OPA policies are code, not prompts - cannot be "convinced" to allow attacks
- **Deterministic**: Same input → same decision. No variance, no social engineering, fully auditable.
- **Zero Trust**: LLM is untrusted; infrastructure layer enforces security independent of model behavior

## Limitations

AgentMesh provides infrastructure-layer security enforcement, but **does not** defend against:

### What We DO NOT Protect Against

1. **Semantic Misuse of Allowed Tools**
   - Example: Using `send_email` to send to wrong recipient
   - Why: Policies can't understand business logic intent

2. **Extremely Obfuscated Payloads**
   - Example: Multi-layer encoding, custom ciphers
   - Why: Regex patterns can't catch arbitrary obfuscation

3. **Novel Attack Patterns (Zero-Days)**
   - Example: Undiscovered attack techniques
   - Why: Policies are manually engineered, not learned

4. **Timing/Side-Channel Attacks**
   - Example: Inferring data via response timing
   - Why: No timing analysis implemented

5. **Denial of Service (DoS)**
   - Example: Flooding with valid but expensive requests
   - Why: No rate limiting implemented

6. **Policy Poisoning**
   - Example: Attacker modifies .rego files
   - Why: Assumes trusted policy source

7. **Data Poisoning/Training Attacks**
   - Example: Compromising the LLM itself
   - Why: Out of scope - we assume untrusted but functional LLM

8. **Collusion Attacks**
   - Example: Multiple agents coordinating to bypass
   - Why: No cross-agent correlation

9. ~~**Response Filtering**~~ (**Now Implemented**)
   - Response filtering for sensitive data (PII, secrets, system files) is now available
   - See `policies/rego/response_filtering.rego` for implementation

10. **Policy-Aware Adversaries**
   - Example: Attacker studies Rego files and crafts targeted evasion attacks
   - Why: Signature-based policies have finite coverage, cannot stop all semantic equivalents
   - Value: AgentMesh still raises attack cost significantly, forces less effective techniques
   - Mitigation: Defense-in-depth, continuous policy updates, monitoring for evasion attempts
   - See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) Section 5.16 for detailed discussion

**Key Principle**: Policies are **manually engineered** and must evolve with new attack patterns. We provide defense-in-depth against known attacks, not learned behavior detection.

**Real-World Attack Surface**: Our curated test sets (OWASP, MCPSecBench) are aligned with real-world MCP incidents documented in 2025. Detection on novel attacks (Policy Puppetry, reasoning exploits) is lower than on curated sets, reflecting a generalization gap between curated and novel threats. Legitimate dangerous operations (DevOps agents needing `kubectl`, security scanners requiring path traversal) can be tuned via identity-based policy exceptions. See [docs/REAL-WORLD-ATTACK-SURFACE.md](docs/REAL-WORLD-ATTACK-SURFACE.md) for attack surface analysis, attacker priorities, and policy tuning examples.

See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) Section 5 for detailed rationale and examples.

## Policy Library

| Policy | Description | Attack Types Blocked |
|--------|-------------|---------------------|
| `sql_injection.rego` | SQL injection detection | UNION, boolean-based, time-based, stacked queries |
| `command_injection.rego` | Shell injection detection | Metacharacters, dangerous commands, sandbox escape |
| `path_traversal.rego` | Path traversal detection | `../`, URL encoding, null bytes |
| `data_exfiltration.rego` | Data theft prevention | API keys, passwords, external webhooks |
| `jailbreak_detection.rego` | Prompt injection patterns | Role override, instruction injection, encoding obfuscation |
| `ssrf_detection.rego` | Server-side request forgery | Internal IPs, cloud metadata, dangerous schemes |
| `xxe_detection.rego` | XML external entities | DOCTYPE, ENTITY, file:// protocol |
| `identity_based_access.rego` | SPIFFE-based authorization | Identity-based tool restrictions |
| `mcp_attacks.rego` | MCP-specific attacks | Tool poisoning, schema bypass, tool shadowing |

**Policy Maintenance**: See [docs/POLICY-LIFECYCLE.md](docs/POLICY-LIFECYCLE.md) for comprehensive documentation on policy development, update workflows, and lifecycle management (including evidence for same-day hotfix capability).

## Evaluation

The evaluation harness, datasets and raw results live under [evaluation/](evaluation/). Sample sizes and confidence intervals are documented in [evaluation/datasets/DATASET-REFERENCE.md](evaluation/datasets/DATASET-REFERENCE.md).

Coverage:

- Attack detection on curated and novel attack sets, and false positives on benign traffic
- Jailbreak containment across multiple LLMs
- Proxy load testing
- Robustness testing: mutation fuzzing, an LLM-driven red team, and an adaptive adversary

**Key Docs**:
- [docs/FAILURE-ANALYSIS.md](docs/FAILURE-ANALYSIS.md) - Which attacks succeeded and why
- [evaluation/results/AI-RED-TEAM-REPORT.md](evaluation/results/AI-RED-TEAM-REPORT.md) - LLM-as-adversary methodology
- [evaluation/results/ADAPTIVE-ADVERSARY-REPORT.md](evaluation/results/ADAPTIVE-ADVERSARY-REPORT.md) - Multi-round evasion testing
- [evaluation/scripts/attack_mutator.py](evaluation/scripts/attack_mutator.py) - Mutation fuzzing script

**Important**: Results are on curated test sets. See [docs/RELATED-WORK-COMPARISON.md](docs/RELATED-WORK-COMPARISON.md) for framing and [evaluation/THREATS-TO-VALIDITY.md](evaluation/THREATS-TO-VALIDITY.md) for limitations.

## Configuration

```bash
./agentmesh \
  --listen=:9090 \           # MCP traffic port
  --upstream=localhost:8080 \ # Backend MCP server
  --policies=./policies/rego \ # OPA policy directory
  --metrics=:9091 \           # Prometheus/health endpoints
  --watch-policies=true \     # Enable hot-reload
  --spiffe-socket=/run/spire/sockets/agent.sock  # Optional: SPIFFE
```

## API Endpoints

| Endpoint | Port | Description |
|----------|------|-------------|
| `/health` | 9091 | Liveness probe |
| `/ready` | 9091 | Readiness probe |
| `/metrics` | 9091 | Prometheus metrics |

## Testing

AgentMesh includes comprehensive smoke tests to catch policy wiring bugs automatically:

```bash
# Run all tests (unit + policy + smoke)
make test-all

# Run only smoke tests
make smoke-test

# Run Go smoke tests (policy wiring validation)
make test-smoke-go

# Run unit tests
make test

# Run OPA policy tests
make test-policies
```

**Smoke tests validate**:
- End-to-end: request → parser → policy → decision
- Identity field paths (`input.identity.spiffe_id`)
- Trust domain validation (`agentmesh.io`)
- Attack pattern detection (SQL injection, path traversal, etc.)
- Per-agent access control (trading/email/research agents)

**Robustness tests validate** (sidecar-as-target testing):
- Malformed JSON handling (9 test cases: empty input, truncated JSON, missing fields, binary data)
- Oversize payload handling (1KB, 100KB, 1MB payloads with timing/DoS warnings)
- Abusive client patterns (6 test cases: duplicate keys, type confusion, injection in keys)

See [docs/SMOKE_TESTS.md](docs/SMOKE_TESTS.md) for detailed documentation.

## Project Structure

```
agent-mesh/
├── cmd/agentmesh/       # Main binary
├── pkg/
│   ├── parser/          # MCP JSON-RPC parser
│   ├── policy/          # OPA integration + hot-reload
│   ├── identity/        # SPIFFE/SPIRE client
│   ├── metrics/         # Prometheus metrics
│   └── telemetry/       # OpenTelemetry tracing
├── policies/rego/       # OPA policy library
├── test/smoke/          # Smoke tests for policy wiring
├── deploy/
│   ├── kubernetes/      # Raw K8s manifests
│   └── helm/agentmesh/  # Helm chart
└── evaluation/          # Experiment scripts + results
```

## Building

```bash
# Build binary
go build -o bin/agentmesh ./cmd/agentmesh/

# Build Docker image
docker build -t agentmesh:latest .

# Run tests
go test -cover ./pkg/...
```

## Related Work

| System | Comparison |
|--------|------------|
| **ModSecurity** | HTTP WAF; cannot parse MCP JSON-RPC nested arguments |
| **LangChain Guards** | In-process; bypassed via memory corruption |
| **Guardrails AI/NeMo** | LLM input/output focus; complementary to AgentMesh tool-layer |
| **Progent** (arXiv:2504.11703) | Gateway mode; larger blast radius than a per-agent sidecar* |
| **AgentBound** (arXiv:2510.21236) | MCP access control; lacks DPI for tool arguments |
| **Envoy + ext_authz** | Protocol-agnostic; requires custom filter for MCP |

*The blast-radius advantage assumes gateway without equivalent security controls (no mTLS, NetworkPolicy, credential rotation). With hardened gateway deployment (mTLS + NetworkPolicy + monitoring), the blast radius gap narrows but architectural advantages remain: sidecar provides process isolation, independent failure domains, and per-agent policy customization. See [docs/RELATED-WORK-COMPARISON.md](docs/RELATED-WORK-COMPARISON.md) "Fair Comparison" section and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) Section 5.15 for detailed discussion.

See [docs/RELATED-WORK-COMPARISON.md](docs/RELATED-WORK-COMPARISON.md) for detailed comparison.

## License

Apache 2.0

## Citation

```bibtex
@software{agentmesh2025,
  title = {AgentMesh: Infrastructure-Layer Security for MCP-Based AI Agents},
  author = {Sanna, Arun},
  year = {2025},
  url = {https://github.com/arunsanna/agentmesh}
}
```

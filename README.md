# AgentMesh

**A policy-enforcing proxy that sits between AI agents and their MCP tool servers and decides, for every message, whether it may pass.**

Policies are written in Rego and evaluated by Open Policy Agent (OPA). They are deterministic code, so the same message gets the same decision whatever model produced it.

## What it does

AgentMesh listens where an agent would connect to a tool server, parses each JSON-RPC message, asks the policy engine for a decision, and either forwards the message or answers with a JSON-RPC error. It does this in both directions: requests and notifications from the agent, and responses and server requests from the tool server.

```text
 agents            AgentMesh proxy                              tool server
┌───────┐      ┌──────────────────────────────────────┐      ┌─────────────┐
│ agent │─────▶│ parse ─▶ request check ─▶ forward ───┼─────▶│ MCP tools   │
│ agent │◀─────│ block or ◀─ response check ◀─ parse ◀┼──────│ (JSON-RPC   │
└───────┘      │ pass                                 │      │  over TCP)  │
               │      │                │              │      └─────────────┘
               │      ▼                ▼              │
               │   policy engine (OPA / Rego)         │
               │      └─ agent registry (JSON data)   │
               └──────────────────────────────────────┘
```

- A denied request gets a JSON-RPC error carrying its id; the tool server never sees it.
- A blocked response is replaced by a JSON-RPC error carrying the original response id.
- A message the parser rejects is never forwarded. Policy evaluation errors count as a deny.
- Each client connection gets its own connection to the tool server.

## Features

- **Policy on every message**: every MCP message gets a decision in both directions, whatever its method. The standard MCP handshake methods are allowed.
- **Strict parsing**: duplicate keys, unexpected top-level keys, case-variant parameter keys and batches are refused, so policy sees what the receiving side will read. `--max-message-size` caps one message.
- **Rego policy library**: detectors for SQL injection, command injection, path traversal, SSRF, XXE, data exfiltration, jailbreak and prompt injection patterns, and MCP-specific attacks such as tool poisoning. See [policies/README.md](policies/README.md).
- **Per-agent tool rules as data**: allowed and blocked tools and limits per SPIFFE ID in a JSON registry file.
- **Management console**: optional web console and API for the registry.
- **Caller authentication**: SPIFFE mutual TLS on the listener.
- **Policy hot reload**: the proxy watches the policy directory and reloads on change.
- **Observability**: Prometheus metrics, `/health` and `/ready` endpoints, OpenTelemetry tracing (set `OTEL_EXPORTER_OTLP_ENDPOINT`), structured logs.
- **Kubernetes**: Helm chart and sample manifests for sidecar and gateway deployments.

## Quick start

You need Docker with Compose v2. Nothing else is installed on your machine.

```bash
git clone https://github.com/arunsanna/agentmesh.git
cd agentmesh
docker compose -f docker/docker-compose.yaml up --build -d --wait
docker compose -f docker/docker-compose.yaml run --rm demo
docker compose -f docker/docker-compose.yaml down
```

The `demo` service sends one allowed tool call and one denied tool call through the proxy, prints each verdict, and exits 0 only when both came out as documented. Details and the expected output are in [docs/QUICKSTART.md](docs/QUICKSTART.md).

## Management console

Per-agent tool rules live in a registry file. An optional console, served by the proxy, edits that file and applies each change to the running policy engine without a restart. It includes a panel to try a tool call and see the verdict.

The console is off by default. It needs `--registry` and a token (`--admin-token-file` or `AGENTMESH_ADMIN_TOKEN`), and a bare port listens on loopback only. See [docs/ADMIN-CONSOLE.md](docs/ADMIN-CONSOLE.md).

## Agent identity

By default the proxy cannot tell callers apart: policy sees the proxy's own identity. With `--mtls` the listener requires mutual TLS, and the caller's SPIFFE ID, from its verified client certificate, is the identity policy sees. Trust material comes from the SPIFFE Workload API or from certificate files.

Mutual TLS is off by default. Gateway mode (one proxy for several agents) refuses to start without it unless you pass `--insecure-no-mtls`. Details are in [SECURITY.md](SECURITY.md).

## Configuration

Configuration is by command-line flag. Run `agentmesh --help` for the full list.

| Flag | Default | Purpose |
|------|---------|---------|
| `--listen` | `:9090` | Address for MCP traffic |
| `--upstream` | `localhost:8080` | Tool server address |
| `--policies` | `./policies/rego` | Policy directory |
| `--watch-policies` | `true` | Reload policies on change |
| `--metrics` | `:9091` | Metrics and health address |
| `--mode` | `sidecar` | `sidecar` or `gateway` |
| `--max-agents` | `100` | Concurrent agents (gateway mode) |
| `--max-message-size` | 1 MiB | Largest accepted JSON-RPC message |
| `--request-timeout` | `30s` | Timeout for individual requests |
| `--registry` | built-in sample agents | Agent registry JSON file |
| `--admin`, `--admin-token-file` | off | Management console address and token file |
| `--spiffe-socket` | none | SPIFFE Workload API socket |
| `--require-spiffe` | `false` | Fail closed without a SPIFFE identity |
| `--mtls` | `false` | Require mutual TLS from callers |
| `--mtls-cert-file`, `--mtls-key-file`, `--mtls-client-ca-file` | none | Certificate files instead of SPIRE |
| `--mtls-trust-domain` | any | Only accept callers from this trust domain |
| `--insecure-no-mtls` | `false` | Allow gateway mode without mutual TLS |
| `--log-level` | `info` | `debug`, `info`, `warn` or `error` |
| `--version` | | Print the version and exit |

[docs/INSTALL.md](docs/INSTALL.md) describes each flag.

## Policy library

The Rego policies are in [policies/rego](policies/rego), each with an OPA test file. Detection policies add `deny` rules; `main.rego` combines them. The table of policies, the input format and how to add one are in [policies/README.md](policies/README.md).

## Deploying

A Helm chart is in [deploy/helm/agentmesh](deploy/helm/agentmesh), and sample manifests for sidecar, gateway and SPIRE setups are in [deploy/kubernetes](deploy/kubernetes). See [deploy/kubernetes/README.md](deploy/kubernetes/README.md) and [docs/INSTALL.md](docs/INSTALL.md).

```bash
helm install agentmesh deploy/helm/agentmesh --set mode=sidecar
```

## Testing

All builds and tests run in containers; see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the commands. The end-to-end smoke script and the Go smoke tests are described in [docs/SMOKE_TESTS.md](docs/SMOKE_TESTS.md).

## Limitations

- **Transport**: the proxy speaks newline-delimited JSON-RPC over raw TCP. It does not speak MCP stdio or the HTTP transport yet.
- **Identity on responses**: request and notification checks get the caller identity; response checks do not.
- **No audit log yet**: decisions go to the process log and to metrics. There is no dedicated, durable audit trail.
- **Denial reasons are returned to the caller**: the error carries the policy's reason text, which tells a probing caller which rule matched.
- **No rate limiting** and no protection against flooding with valid requests.
- **Pattern-based policies** have finite coverage. They do not catch semantic misuse of an allowed tool, heavily obfuscated payloads or new attack patterns.
- **Policy source is trusted**: anyone who can change the policy files or the registry changes what is allowed.
- **Mutual TLS is off by default**, and certificate files are read once at start-up; rotate them by restarting the proxy.
- **Admin console** serves plain HTTP; put it behind TLS or a port-forward if it must be reached from elsewhere.

See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for what AgentMesh does and does not protect against.

## Documentation

The index is [docs/README.md](docs/README.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md). Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

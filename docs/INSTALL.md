# Installation Guide

## Prerequisites

### Required
- **Docker 20.10+**: https://docs.docker.com/get-docker/ (with Compose v2)

### Optional
- **Kubernetes 1.28+** and **Helm 3**: For cluster deployment
- Go, OPA and Node are only needed inside the build containers; see [DEVELOPMENT.md](DEVELOPMENT.md). You do not need them on your machine.

## Quick Install

### Try it first

The [quick start](QUICKSTART.md) builds the proxy and a mock tool server in containers and shows one allowed and one denied tool call.

### Build the image

```bash
git clone https://github.com/arunsanna/agentmesh.git
cd agentmesh
docker build -f docker/Dockerfile -t agentmesh:latest .
```

The binary prints its version with `docker run --rm agentmesh:latest --version` (expected: `AgentMesh v0.3.0 (built: ...)`).

### Run the image

```bash
# Mount your own policies (the image already contains policies/rego)
docker run -p 9090:9090 -p 9091:9091 \
  -v "$(pwd)/policies/rego:/policies" \
  agentmesh:latest \
  --policies=/policies --upstream=<tool-server-host>:<port>
```

The proxy speaks newline-delimited JSON-RPC over raw TCP on `--listen`. Health, readiness and metrics are served over HTTP on `--metrics`.

### Using Helm (Kubernetes)

```bash
helm install agentmesh deploy/helm/agentmesh \
  --set mode=sidecar \
  --set proxy.listenPort=9090

kubectl get pods -l app=agentmesh
```

See [deploy/kubernetes/README.md](../deploy/kubernetes/README.md) for raw manifests and deployment modes.

## Configuration

### Command-Line Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--listen` | `:9090` | MCP traffic listen address |
| `--upstream` | `localhost:8080` | Upstream MCP server |
| `--policies` | `./policies/rego` | OPA policy directory |
| `--metrics` | `:9091` | Metrics/health endpoint |
| `--spiffe-socket` | (empty) | SPIFFE workload API socket |
| `--require-spiffe` | `false` | Require SPIFFE identity (fail-closed) |
| `--request-timeout` | `30s` | Request timeout (slowloris protection) |
| `--max-message-size` | `1048576` | Maximum size in bytes of one JSON-RPC message; larger messages are rejected |
| `--mode` | `sidecar` | Deployment mode: sidecar or gateway |
| `--max-agents` | `100` | Max concurrent agents (gateway mode) |
| `--mtls` | `false` | Require mutual TLS on the proxy listener; the caller's SPIFFE ID becomes the identity policy sees. Required in gateway mode |
| `--mtls-cert-file` | (empty) | Server certificate (PEM) for mutual TLS without SPIRE; give together with `--mtls-key-file` and `--mtls-client-ca-file` |
| `--mtls-key-file` | (empty) | Server private key (PEM) for `--mtls-cert-file` |
| `--mtls-client-ca-file` | (empty) | Trust bundle (PEM) of the authorities whose client certificates are accepted |
| `--mtls-trust-domain` | (empty) | Only accept callers from this SPIFFE trust domain |
| `--insecure-no-mtls` | `false` | Allow gateway mode without mutual TLS (callers are not authenticated; logs a warning) |
| `--watch-policies` | `true` | Enable policy hot-reload |
| `--registry` | (empty) | Agent registry JSON file; empty uses the built-in sample agents ([ADMIN-CONSOLE.md](ADMIN-CONSOLE.md)) |
| `--admin` | (empty) | Admin console listen address; empty disables it |
| `--admin-token-file` | (empty) | File holding the admin bearer token (or set `AGENTMESH_ADMIN_TOKEN`) |
| `--version` | `false` | Show version and exit |
| `--log-level` | `info` | Log level (debug, info, warn, error) |

Without `--mtls-cert-file`, `--mtls-key-file` and `--mtls-client-ca-file`, `--mtls` takes the server certificate and trust bundle from the SPIFFE Workload API at `--spiffe-socket`. Certificate files are read once at start-up.

## Verification

Build, test and lint commands, all container-only, are in [DEVELOPMENT.md](DEVELOPMENT.md). The end-to-end checks are described in [SMOKE_TESTS.md](SMOKE_TESTS.md).

## Troubleshooting

### Docker build fails

Make sure the Docker daemon is running (`docker info`) and that you build from the repository root, because the Dockerfile copies the whole tree.

### Policies not loading

Check that the policy directory you mounted holds `.rego` files and that `--policies` points at the path inside the container.

### SPIFFE connection failed

If you use SPIFFE, make sure the SPIRE agent socket is mounted into the container and that `--spiffe-socket` names it. Without a socket the proxy falls back to a mock identity (`spiffe://mock.local/mock/agent`), which is meant for local testing only.

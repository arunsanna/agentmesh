# Installation Guide

## Prerequisites

### Required
- **Go 1.24+**: https://go.dev/dl/
- **Docker 20.10+**: https://docs.docker.com/get-docker/

### Optional
- **Kubernetes 1.28+**: For cluster deployment
- **OPA CLI**: For `make test-policies` (https://www.openpolicyagent.org/docs/latest/#running-opa)

## Quick Install

### From Source

```bash
# Clone repository
git clone https://github.com/arunsanna/agentmesh
cd agentmesh

# Build binary
make build

# Verify installation
./bin/agentmesh --version
# Expected: AgentMesh v0.1.0 (built: ...)
```

### Using Docker

```bash
# Build image
docker build -f docker/Dockerfile -t agentmesh:latest .

# Run with default policies
docker run -p 9090:9090 -p 9091:9091 \
  -v $(pwd)/policies/rego:/policies \
  agentmesh:latest \
  --policies=/policies
```

### Using Helm (Kubernetes)

```bash
# Add to your cluster
helm install agentmesh deploy/helm/agentmesh \
  --set mode=sidecar \
  --set proxy.listenPort=9090

# Verify
kubectl get pods -l app=agentmesh
```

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
| `--log-level` | `info` | Log level (debug, info, warn, error) |

Without `--mtls-cert-file`, `--mtls-key-file` and `--mtls-client-ca-file`, `--mtls` takes the server certificate and trust bundle from the SPIFFE Workload API at `--spiffe-socket`. Certificate files are read once at start-up.

## Verification

```bash
# Run all tests
make test-all

# Expected output:
# ok  github.com/arunsanna/agentmesh/pkg/parser
# ok  github.com/arunsanna/agentmesh/pkg/policy
# ok  github.com/arunsanna/agentmesh/pkg/metrics
# ok  github.com/arunsanna/agentmesh/pkg/identity
# ok  github.com/arunsanna/agentmesh/test/smoke
# ok  github.com/arunsanna/agentmesh/test/bypass
```

## Troubleshooting

### Build Fails with Go Version Error

Ensure Go 1.24+ is installed:
```bash
go version
# Should show: go version go1.24.x ...
```

### Docker Build Fails

Ensure Docker daemon is running:
```bash
docker info
```

### Policies Not Loading

Check policy directory exists and contains `.rego` files:
```bash
ls -la ./policies/rego/*.rego
```

### SPIFFE Connection Failed

If using SPIFFE, ensure SPIRE agent is running:
```bash
spire-agent healthcheck -socketPath /run/spire/sockets/agent.sock
```

# Installation Guide

## Prerequisites

### Required
- **Go 1.24+**: https://go.dev/dl/
- **Docker 20.10+**: https://docs.docker.com/get-docker/

### Optional (for full evaluation)
- **Python 3.9+**: For evaluation scripts
- **k6**: For load testing (https://k6.io/docs/get-started/installation/)
- **Kubernetes 1.28+**: For K8s experiments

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
| `--mode` | `sidecar` | Deployment mode: sidecar or gateway |
| `--max-agents` | `100` | Max concurrent agents (gateway mode) |
| `--watch-policies` | `true` | Enable policy hot-reload |
| `--log-level` | `info` | Log level (debug, info, warn, error) |

### Environment Variables

#### Local Development

For evaluation scripts, use `.env` file (development only):

```bash
cd evaluation
cp .env.example .env
# Edit .env with your API keys
```

**Required variables:**
- `OPENROUTER_API_KEY`: OpenRouter API key (https://openrouter.ai/keys)
- `GOOGLE_CLOUD_PROJECT`: GCP project ID
- `GOOGLE_CLOUD_LOCATION`: GCP region (default: us-central1)

**Optional:**
- `GOOGLE_APPLICATION_CREDENTIALS`: Path to service account JSON (local dev only)

#### Production / CI/CD

**DO NOT use .env files in production.** Instead, set environment variables directly:

```bash
# GitHub Actions: Use repository secrets
# Settings → Secrets and variables → Actions → New repository secret

# Kubernetes: Use Secrets
kubectl create secret generic agentmesh-eval \
  --from-literal=OPENROUTER_API_KEY=sk-or-v1-... \
  --from-literal=GOOGLE_CLOUD_PROJECT=your-project-id

# Docker: Pass as environment variables
docker run -e OPENROUTER_API_KEY=$OPENROUTER_API_KEY \
  -e GOOGLE_CLOUD_PROJECT=$GOOGLE_CLOUD_PROJECT \
  agentmesh:latest

# For GCP: Use Workload Identity instead of service account keys
# https://cloud.google.com/kubernetes-engine/docs/how-to/workload-identity
```

**Security best practices:**
- Never commit `.env` files or API keys to version control
- Use secret management solutions (GitHub Secrets, HashiCorp Vault, GCP Secret Manager)
- Rotate API keys regularly
- Use Workload Identity or IRSA for cloud provider authentication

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

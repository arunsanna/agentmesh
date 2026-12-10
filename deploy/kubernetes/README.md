# Kubernetes Deployment

Deploy AgentMesh to Kubernetes as a sidecar next to each agent, or as a shared gateway.

## Prerequisites

- Kubernetes 1.28+
- kubectl configured
- Helm 3 (for the Helm chart)
- An image of AgentMesh your cluster can pull. Build it with `docker build -f docker/Dockerfile -t agentmesh:latest .` and push it to your registry. The manifests use placeholder image names; replace them.

## Quick start

### Helm

```bash
# From the repository root
helm install agentmesh deploy/helm/agentmesh \
  --set mode=sidecar \
  --set proxy.listenPort=9090

kubectl get pods -l app=agentmesh
```

The chart's values are in `deploy/helm/agentmesh/values.yaml`: `mode` (`sidecar` or `standalone`), `image`, `proxy`, `resources`, `spiffe`, `mtls`, `metrics`, `policies` and `securityContext`.

### Raw manifests

```bash
kubectl apply -f deploy/kubernetes/sidecar.yaml

kubectl create configmap agentmesh-policies \
  --from-file=policies/rego/
```

## Deployment modes

### Sidecar (default)

Each agent pod gets its own AgentMesh container:

```yaml
spec:
  containers:
  - name: agent
    image: my-agent:latest
  - name: agentmesh
    image: agentmesh:latest
    args:
      - --mode=sidecar
      - --listen=:9090
      - --upstream=localhost:8080
```

One proxy per agent keeps the blast radius to one agent and lets each agent have its own policy.

### Gateway

One AgentMesh instance serves several agents. Gateway mode refuses to start unless callers are authenticated with mutual TLS (`--mtls`) or you pass `--insecure-no-mtls`, which leaves callers unauthenticated and is not recommended.

```yaml
args:
  - --mode=gateway
  - --max-agents=100
  - --mtls
  - --spiffe-socket=/run/spire/sockets/agent.sock
```

The sample `gateway-deployment.yaml` shows a gateway deployment.

## Configuration

Configuration is by command-line flag; the full list is in [docs/INSTALL.md](../../docs/INSTALL.md). The proxy reads one environment variable for tracing, `OTEL_EXPORTER_OTLP_ENDPOINT`, and `AGENTMESH_ADMIN_TOKEN` for the admin console token.

## SPIFFE/SPIRE

For workload identity:

1. Deploy SPIRE (see `spire-deployment.yaml`).
2. Register workload entries.
3. Start AgentMesh with the Workload API socket:

```bash
agentmesh --spiffe-socket=/run/spire/sockets/agent.sock --mtls
```

`--require-spiffe` makes the proxy fail closed when it cannot get a SPIFFE identity.

## Monitoring

Health, readiness and metrics are served over HTTP on the `--metrics` address (default `:9091`): `/health`, `/ready` and `/metrics`.

```yaml
livenessProbe:
  httpGet:
    path: /health
    port: 9091
readinessProbe:
  httpGet:
    path: /ready
    port: 9091
```

The chart can create a ServiceMonitor for the Prometheus Operator (`metrics.serviceMonitor.enabled`).

## Files

| File | Description |
|------|-------------|
| `sidecar.yaml` | Sidecar deployment sample |
| `gateway-deployment.yaml` | One shared proxy that all agents route through |
| `real-deployment.yaml` | SPIRE identity, NetworkPolicy, sidecar injection and several sample agents, with a mock tool server upstream |
| `spire-deployment.yaml` | SPIRE server and agent |
| `test-deployment.yaml` | Sidecar test deployment with a mock tool server |

The sample manifests use the namespace `agentmesh-eval`. It appears in SPIFFE IDs used by the sample registry, so keep it unless you change both.

## Troubleshooting

### Policies not loading

```bash
kubectl describe configmap agentmesh-policies
kubectl logs <pod> -c agentmesh
```

### SPIFFE connection failed

```bash
kubectl exec -it <spire-agent-pod> -- \
  /opt/spire/bin/spire-agent healthcheck \
  -socketPath /run/spire/sockets/agent.sock
```

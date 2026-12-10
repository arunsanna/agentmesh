# Kubernetes Deployment

Deploy AgentMesh to Kubernetes as a sidecar proxy.

## Prerequisites

- Kubernetes 1.28+
- kubectl configured
- Helm 3.x (for Helm deployment)

## Quick Start

### Using Helm (Recommended)

```bash
# Install AgentMesh
helm install agentmesh ../helm/agentmesh \
  --set mode=sidecar \
  --set proxy.listenPort=9090

# Verify
kubectl get pods -l app=agentmesh
```

### Using Raw Manifests

```bash
# Apply manifests
kubectl apply -f sidecar.yaml

# Apply policies as ConfigMap
kubectl create configmap agentmesh-policies \
  --from-file=../../policies/rego/
```

## Deployment Modes

### Sidecar Mode (Default)

Each agent pod gets its own AgentMesh sidecar:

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

**Advantages**:
- Smaller blast radius (one agent per proxy)
- Per-agent policy customization
- Independent failure domains

### Gateway Mode

Single AgentMesh instance for multiple agents:

```yaml
spec:
  containers:
  - name: agentmesh
    image: agentmesh:latest
    args:
      - --mode=gateway
      - --max-agents=100
      - --require-spiffe=true
```

**Use When**:
- Resource-constrained environments
- Centralized policy enforcement
- Multi-tenant clusters

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `AGENTMESH_LISTEN` | Listen address | `:9090` |
| `AGENTMESH_UPSTREAM` | Upstream MCP server | `localhost:8080` |
| `AGENTMESH_POLICIES` | Policy directory | `/policies` |
| `AGENTMESH_LOG_LEVEL` | Log level | `info` |

### Helm Values

```yaml
# values.yaml
mode: sidecar
proxy:
  listenPort: 9090
  metricsPort: 9091
policies:
  configMapName: agentmesh-policies
spiffe:
  enabled: true
  socketPath: /run/spire/sockets/agent.sock
```

## NetworkPolicy

Recommended NetworkPolicy for agent pods:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: agent-isolation
spec:
  podSelector:
    matchLabels:
      app: agent
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: agentmesh
    ports:
    - port: 9090
```

## SPIFFE/SPIRE Integration

For cryptographic identity binding:

1. Deploy SPIRE (see `spire-deployment.yaml`)
2. Register workload entries
3. Enable SPIFFE in AgentMesh:

```bash
./agentmesh \
  --spiffe-socket=/run/spire/sockets/agent.sock \
  --require-spiffe=true
```

## Monitoring

### Health Checks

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

### Prometheus Metrics

Scrape configuration:

```yaml
- job_name: agentmesh
  kubernetes_sd_configs:
  - role: pod
  relabel_configs:
  - source_labels: [__meta_kubernetes_pod_label_app]
    regex: agentmesh
    action: keep
```

## Files

| File | Description |
|------|-------------|
| `sidecar.yaml` | Sidecar deployment manifest |
| `gateway.yaml` | Gateway deployment manifest |
| `real-deployment.yaml` | Production-ready deployment |
| `spire-deployment.yaml` | SPIRE server/agent deployment |
| `networkpolicy.yaml` | Agent isolation policy |

## Troubleshooting

### Policies Not Loading

```bash
# Check ConfigMap
kubectl describe configmap agentmesh-policies

# Check pod logs
kubectl logs <pod> -c agentmesh
```

### SPIFFE Connection Failed

```bash
# Verify SPIRE agent
kubectl exec -it spire-agent-xxx -- \
  /opt/spire/bin/spire-agent healthcheck \
  -socketPath /run/spire/sockets/agent.sock
```

### High Latency

1. Check pod resource limits
2. Enable connection pooling
3. Consider horizontal scaling

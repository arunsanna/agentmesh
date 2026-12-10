# Quick Start

Run AgentMesh in containers and watch it allow one tool call and deny another.
Nothing is installed on your machine apart from Docker.

## Prerequisites

- Docker with the compose plugin (`docker compose version` prints a version).

## Run it

```bash
git clone https://github.com/arunsanna/agentmesh.git
cd agentmesh
docker compose -f docker/docker-compose.yaml up --build -d --wait
docker compose -f docker/docker-compose.yaml run --rm demo
docker compose -f docker/docker-compose.yaml down
```

- `up --build -d --wait` builds both images from the repository root and returns
  once the proxy and the mock tool server accept connections. The first build
  downloads base images and builds the console, so it takes longer than later runs.
- `run --rm demo` starts the `demo` service, which `up` does not start. It sends
  two tool calls through the proxy and prints one line for each.
- `down` stops and removes the containers and the network.

## Expected output

```text
tool=read_file verdict=ALLOWED reason=reached the tool server
tool=execute_command verdict=DENIED reason=Access denied: Identity spiffe://mock.local/mock/agent is not authorized to use tool 'execute_command'; Tool 'execute_command' is permanently blocked (dangerous operation)
demo ok: one call allowed, one call denied
```

The demo exits 0 only when the first call is allowed and the second is denied. If
either verdict differs it prints `demo failed: a verdict was not the documented one`
and exits 1. CI runs these same commands on every pull request.

## What the two calls show

The stack has three services:

| Service | What it is |
|---|---|
| `mock-mcp-server` | A tiny tool server (`cmd/mock-mcp-server`) that answers every `tools/call` with `Tool executed successfully`. |
| `agentmesh` | The proxy, listening on port 9090 inside the compose network and forwarding to the mock server. |
| `demo` | A shell script (`test/quickstart/demo.sh`) that sends the two calls and checks the verdicts. |

The proxy speaks newline-delimited JSON-RPC over TCP. Every message gets a policy
decision before it is forwarded.

**Allowed call.** `read_file` with the path `/tmp/notes.txt`. The request is
evaluated against the Rego policies in `policies/rego` and the agent registry in
`test/quickstart/registry.json`. The caller's identity lists `read_file` as an
allowed tool, so the request is forwarded and the mock server's answer comes back.

**Denied call.** `execute_command`. The registry blocks it for this identity and
the policies block it as a dangerous tool, so the proxy answers with a JSON-RPC
error (`Access denied: ...`) and the request never reaches the tool server. The
reason printed in the demo is the one the proxy returned.

### About the identity

The proxy normally takes the caller's identity from SPIFFE. The compose file
points it at a SPIFFE socket that does not exist, so after waiting for it (up to
about 10 seconds) the proxy falls back to a mock identity,
`spiffe://mock.local/mock/agent`. The registry fixture trusts the domain
`mock.local` and lists that identity, which is why `read_file` is allowed.

This is for trying the product only. The mock identity does not authenticate the
caller. For real callers, use SPIFFE mutual TLS on the listener (the `--mtls`
flags; gateway mode requires it unless you pass an explicit insecure flag). The
compose file publishes no host port, so only containers in this stack can reach
the proxy, and it does not enable the admin console.

## Look at the proxy log

While the stack is up:

```bash
docker compose -f docker/docker-compose.yaml logs agentmesh
```

## Next steps

- [ADMIN-CONSOLE.md](ADMIN-CONSOLE.md): the agent registry, the admin API and the
  web console. The console is off by default and needs a registry file and a token.
- [INSTALL.md](INSTALL.md): install the proxy outside this demo.
- [DEVELOPMENT.md](DEVELOPMENT.md): run the tests, lint and builds in containers.
- [SECURITY.md](../SECURITY.md) and [THREAT-MODEL.md](THREAT-MODEL.md): what the
  proxy does and does not protect against.

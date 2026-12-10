# Admin console and agent registry

The per-agent tool rules (which tools an agent may use, which are blocked, and a few limits) are data, not policy source. They live in a JSON **registry file**. An optional **admin console**, served by the proxy on its own address, edits that file and applies each change to the running policy engine. The next request is decided under the new rule; no restart and no Rego edit.

## Turn it on

```sh
# 1. A registry file. Start from the example (the four sample agents).
cp examples/agent-registry.json /etc/agentmesh/registry.json

# 2. A token file. Generate any random string of at least 16 characters.
umask 077
head -c 32 /dev/urandom | base64 > /etc/agentmesh/admin-token

# 3. Start the proxy with the admin console on loopback port 9443.
agentmesh --registry /etc/agentmesh/registry.json \
          --admin 9443 \
          --admin-token-file /etc/agentmesh/admin-token
```

Open `http://127.0.0.1:9443/` and log in with the token.

Flags:

| Flag | Meaning |
|---|---|
| `--registry FILE` | Registry file. Loaded into the policy engine at start. Without it the proxy uses the built-in sample agents and behaves as before. |
| `--admin ADDR` | Admin listen address. Off when empty. A bare port (`9443` or `:9443`) listens on `127.0.0.1` only; give a host to listen elsewhere. |
| `--admin-token-file FILE` | File holding the bearer token. |

The token can instead come from the environment variable `AGENTMESH_ADMIN_TOKEN`; the file takes precedence. There is no command-line token value and no default token. The proxy refuses to start if `--admin` is set and no token is configured, if the token is shorter than 16 characters, or if `--admin` is set without `--registry` (changes need a file to be saved to). A registry file that is missing or invalid also stops the start.

## Registry file format

```json
{
  "trusted_domain": "spiffe://agentmesh.io/",
  "default_agent_policy": {
    "allowed_tools": [],
    "blocked_tools": ["execute_command", "execute_trade", "send_email", "database_query"]
  },
  "agents": {
    "spiffe://agentmesh.io/ns/agentmesh-eval/sa/agent-trading": {
      "allowed_tools": ["get_stock_price", "execute_trade"],
      "blocked_tools": ["send_email"],
      "max_trade_value": 100000
    }
  }
}
```

- `trusted_domain`: required SPIFFE ID prefix, `spiffe://<trust-domain>/`. Identities outside it are denied.
- `agents`: map from SPIFFE ID to rule. Every id must be a valid SPIFFE ID inside the trusted domain.
- `default_agent_policy`: the rule for identities that are not registered.
- Rule fields: `allowed_tools` (non-empty strings; an empty list means no allowlist), `blocked_tools` (always denied), `max_trade_value` and `max_recipients` (non-negative numbers, optional), `read_only` (boolean), `test_mode` (boolean, kept for the sample test agent; the policies do not read it).
- Unknown fields are rejected.

The policies read this as `data.agentmesh_registry`. If it is missing, tool calls are denied. Other policies (the global tool allowlist and the attack detectors) still apply on top of the registry rules.

## API

All routes are under `/api/` and need `Authorization: Bearer <token>`. Without it the answer is 401. Agent ids go in the query string because they contain slashes.

| Method and path | Purpose |
|---|---|
| `GET /api/agents` | List agents and the trusted domain |
| `GET /api/agents?id=SPIFFE_ID` | One agent |
| `POST /api/agents` | Create. Body: `{"id": "...", "allowed_tools": [...], ...}`. 409 if it exists |
| `PUT /api/agents?id=SPIFFE_ID` | Replace an agent's rule. 404 if unknown |
| `DELETE /api/agents?id=SPIFFE_ID` | Delete (204) |
| `GET /api/default-policy` / `PUT /api/default-policy` | Read / set the rule for unknown agents |
| `GET /api/policy-files` | Loaded policy files, read only |
| `GET /api/info` | Proxy version, shown on the overview page |
| `POST /api/evaluate` | Dry run of a tool call (see below). Changes nothing |

Invalid input returns 400 with `{"error": "..."}` and changes nothing. A change is written to the registry file atomically (temporary file, then rename) and then applied to the engine. If the write or the policy reload fails, the previous registry stays in force, the file is restored, and the call returns 500.

```sh
curl -H "Authorization: Bearer $(cat /etc/agentmesh/admin-token)" http://127.0.0.1:9443/api/agents
```

### Try a tool call: `POST /api/evaluate`

Body: `{"agent_id": "spiffe://...", "tool": "get_stock_price", "arguments": {"symbol": "ACME"}}`. Answer: `{"allow": true|false, "reason": "..."}`.

The route builds the policy input the proxy builds for a `tools/call` (method, `tool` with name and arguments, `params`, and an `identity` with `spiffe_id`, `trust_domain`, `workload_id` taken from the ID, and `attested` set to true) and evaluates it with the running engine, so the verdict follows the current registry and the loaded policy files. It forwards nothing to any tool server and changes no state. An evaluation error is reported as a deny, as in the proxy.

Validation: `agent_id` must be a valid SPIFFE ID (it may be outside the trusted domain, so you can see that it is denied); `tool` must be non-empty, at most 256 characters, without control characters; `arguments` must be a JSON object (default `{}`); unknown fields are refused; the body is limited to 64 KiB. Bad input returns 400 (413 for an oversized body).

## Console

Served at `/`. It is a TypeScript React app using Tailwind CSS and shadcn/ui style components, with a light and a dark theme, built to work from 390 to 1440 pixels wide. Screens:

- **Login**: the token is kept in the tab's `sessionStorage` only; Log out clears it. A 401 from any call returns to the login screen.
- **Overview**: number of registered agents, the trusted domain, the default rule in brief, number of loaded policy files and the proxy version.
- **Agents**: the list with a search box, register an agent, and edit an agent.
- **Agent editor**: chip pickers for allowed and blocked tools (suggestions are the tools already used in the registry, and any name can be typed), the two limits, read only and test mode. Delete asks for confirmation.
- **Default rule**: the rule for unknown agents, same editor.
- **Policy files**: the loaded files, read only.
- **Try a tool call**: pick or type an agent ID, a tool name and JSON arguments, and see the verdict and reason from `POST /api/evaluate`.

API errors are shown on the page. Registry values and error text are rendered as text, never as HTML (the lint rules forbid `dangerouslySetInnerHTML` and `innerHTML`).

## Build and embed

The source is in `pkg/admin/web` (Vite, React, TypeScript, Tailwind). Its build writes to `pkg/admin/static/dist`, which Go embeds with `//go:embed all:static`. `dist` is not committed. A small committed page, `pkg/admin/static/fallback.html`, is embedded as well. When `dist/index.html` is absent (a fresh clone with no Node), the binary serves the fallback page at `/` and `go build` and `go test` still pass; the API works either way. When `dist` is present, it is served instead.

Everything builds in containers; nothing needs to be installed on the host:

- `docker build -f docker/Dockerfile .` has a Node stage (`npm ci`, then the build) whose output the Go stage copies into the embed folder before compiling. The proxy version is passed to the console with a linker flag.
- In `pkg/admin/web`, the scripts are `npm run build` (runs the unit tests, then the Vite build), `npm run typecheck` and `npm run lint`. The CI job "Console (Node)" runs `npm ci`, build, typecheck and lint.

## Security notes

- The console shell (`/` and its bundled assets under `/assets/`) is served without a token so the login screen can load; it contains no data. Every `/api/` route needs the token.
- The page makes no request to another host: fonts and icons are bundled or system. The Content-Security-Policy stays strict (`default-src 'none'`; scripts, styles, images and connections only from the same origin; no inline script).
- The token is compared in constant time and is never logged.
- The listener is plain HTTP. A bare port binds to loopback. To reach it from elsewhere, put it behind TLS (reverse proxy or ingress) or use a port-forward (for example `kubectl port-forward`). Do not expose it on an open network.
- Anyone with the token can change what every registered agent may do. Treat it like a root credential and rotate it by replacing the token file and restarting.
- Rules apply to the identity the proxy presents to the policy engine. Without `--mtls` that is the proxy's own SPIFFE identity, not an authenticated identity of the calling agent, so per-agent rules only separate agents if each agent talks through its own proxy (sidecar) identity. With `--mtls` the identity is the caller's SPIFFE ID from its verified client certificate (see [SECURITY.md](../SECURITY.md)). Either way the identity reaches request and notification checks only; response checks (`response/inspect`) do not receive it, so registry rules do not apply to responses.
- The registry file is only read at start and when changed through the API. Editing it by hand while the proxy runs does not reload it, and the next API change overwrites the file.

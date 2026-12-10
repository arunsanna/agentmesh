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

Invalid input returns 400 with `{"error": "..."}` and changes nothing. A change is written to the registry file atomically (temporary file, then rename) and then applied to the engine. If the write or the policy reload fails, the previous registry stays in force, the file is restored, and the call returns 500.

```sh
curl -H "Authorization: Bearer $(cat /etc/agentmesh/admin-token)" http://127.0.0.1:9443/api/agents
```

## Console

Served at `/`: plain HTML, CSS and JavaScript embedded in the binary, no external requests, no build step. It has a login screen (the token is kept in the tab's `sessionStorage` only), the agent list, a register form, an edit form for allowed tools, blocked tools and limits, delete with a confirm, the default rule, and the list of loaded policy files. API errors are shown on the page.

## Security notes

- The console shell (`/`, `/app.js`, `/style.css`) is served without a token so the login screen can load; it contains no data. Every `/api/` route needs the token.
- The token is compared in constant time and is never logged.
- The listener is plain HTTP. A bare port binds to loopback. To reach it from elsewhere, put it behind TLS (reverse proxy or ingress) or use a port-forward (for example `kubectl port-forward`). Do not expose it on an open network.
- Anyone with the token can change what every registered agent may do. Treat it like a root credential and rotate it by replacing the token file and restarting.
- Rules apply to the identity the proxy presents to the policy engine. That is the proxy's own SPIFFE identity, not an authenticated identity of the calling agent, so per-agent rules only separate agents if each agent talks through its own proxy (sidecar) identity.
- The registry file is only read at start and when changed through the API. Editing it by hand while the proxy runs does not reload it, and the next API change overwrites the file.

## 3. Attack Surface

### 3.1 MCP Protocol Layer

#### 3.1.1 `tools/call` Requests

- **Vector**: JSON-RPC request with `params.name` (tool name) and `params.arguments` (arbitrary JSON)
- **Attacks**:
  - Tool name injection (if tool routing is dynamic)
  - Argument injection (SQL, command, path, LDAP, XML)
  - Type confusion (passing string where integer expected)
  - Schema bypass (adding unexpected fields)
- **Defense**: OPA policies parse and validate every argument before forwarding

#### 3.1.2 Tool Arguments

- **Vector**: Nested JSON objects in `params.arguments`
- **Attacks**:
  - SQL injection via `query` parameter
  - Command injection via `command` parameter
  - Path traversal via `file_path` parameter
  - SSRF via `url` parameter
  - XXE via `xml_content` parameter
- **Defense**: Argument-specific Rego policies (1,688 LOC across 12 policies)

#### 3.1.3 Tool Responses

- **Vector**: MCP server returns `result` or `error` objects
- **Attacks**:
  - Data exfiltration via error messages
  - Credential leakage in stack traces
  - Sensitive data in benign-looking responses
- **Defense**: Response filtering policies (implemented in `policies/rego/response_filtering.rego` and `response_inspection.rego`; see [Section 7](07-future-work.md))

### 3.2 Identity and Authorization

#### 3.2.1 SPIFFE Identity Spoofing

- **Vector**: Agent presents forged or invalid SVID
- **Attacks**:
  - Impersonate another agent to access restricted tools
  - Forge JWT-SVID claims (e.g., `user_id`)
  - Replay expired SVIDs
- **Defense**: SPIFFE client validates SVIDs against SPIRE server

#### 3.2.2 User-to-Agent Binding

- **Vector**: User delegates access to agent via attenuated token
- **Attacks**:
  - Token theft/replay to invoke tools as another user
  - Privilege escalation by forging `user_id` claim
  - Tool access without proper user consent
- **Defense**: `identity_based_access.rego` enforces user-tool mappings

### 3.3 Network Layer

#### 3.3.1 Internal Network Access

- **Vector**: SSRF attacks to reach internal services
- **Attacks**:
  - Access cloud metadata (169.254.169.254)
  - Scan internal networks (10.0.0.0/8, 192.168.0.0/16)
  - Exploit unprotected internal APIs
- **Defense**: `ssrf_detection.rego` blocks private IPs, dangerous schemes

#### 3.3.2 Data Exfiltration Channels

- **Vector**: External HTTP/DNS requests in tool arguments
- **Attacks**:
  - Webhook exfiltration (send data to attacker-controlled URL)
  - DNS tunneling (encode data in subdomain queries)
  - Base64-encoded payloads in URLs
- **Defense**: `data_exfiltration.rego` blocks external webhooks, suspicious domains

---


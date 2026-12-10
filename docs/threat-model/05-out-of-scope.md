## 5. Out of Scope

### 5.1 Infrastructure Compromise

AgentMesh **does not** protect against:

1. **Container Escape**: Attacker breaks out of Kubernetes Pod (e.g., CVE-2022-0185)
2. **Control Plane Compromise**: Attacker gains access to etcd or Kubernetes API server
3. **Node Compromise**: Attacker gains root on the underlying host
4. **SPIFFE Trust Root**: Attacker compromises SPIRE server's signing keys

**Rationale**: These are infrastructure-layer failures that AgentMesh assumes do not occur. Defense requires hardened Kubernetes, vulnerability management, and HSM-backed SPIRE.

### 5.2 Supply Chain Attacks

AgentMesh **does not** protect against:

1. **Backdoored Policies**: Attacker injects malicious Rego code into `policies/rego/`
2. **Compromised Build**: Attacker tampers with AgentMesh binary during CI/CD
3. **Dependency Poisoning**: Attacker compromises Go dependencies (e.g., OPA library)
4. **Image Tampering**: Attacker modifies AgentMesh Docker image in registry

**Rationale**: Defending the supply chain requires policy signing (in-toto, Sigstore), SBOM verification, and image scanning—orthogonal to runtime enforcement.

### 5.3 Cryptographic Attacks

AgentMesh **does not** protect against:

1. **SVID Forgery**: Attacker breaks X.509/JWT cryptography to forge identities
2. **TLS MitM**: Attacker intercepts mTLS traffic between AgentMesh and MCP server
3. **Weak Key Generation**: SPIRE uses weak RSA keys or broken RNGs

**Rationale**: Assumes standard cryptographic primitives (RSA 2048+, ECDSA P-256+) are secure and properly implemented.

### 5.4 Denial of Service (DoS)

AgentMesh **does not** protect against:

1. **Request Flooding**: Attacker sends millions of `tools/call` requests to exhaust CPU
2. **Policy Explosion**: Attacker crafts inputs that trigger exponential Rego evaluation
3. **Resource Exhaustion**: Attacker fills up disk with logs or metrics

**Rationale**: Rate limiting and resource quotas are not yet implemented. Future work will add:

- Per-agent rate limits (e.g., 100 req/s)
- OPA query timeouts (e.g., 100ms max)
- Disk quotas for logs/metrics
- **Request size limits** (e.g., 1MB max payload) - Currently tested via robustness tests (`TestRobustnessOversizePayload` handles up to 1MB)

**Current Robustness Testing** (implemented in `test/smoke/smoke_test.go`):

- Malformed JSON handling: 9 test cases validating parser rejection of invalid inputs
- Oversize payload handling: Tests 1KB, 100KB, 1MB payloads with timing warnings
- Abusive client patterns: 6 test cases for type confusion, duplicate keys, injection in keys

### 5.6 Zero-Day Exploits

AgentMesh **does not** protect against:

1. **Unknown Attack Vectors**: Attacks not covered by the 12 existing policies
2. **Policy Bypass**: Novel techniques that evade existing Rego rules
3. **OPA Vulnerabilities**: Security bugs in the OPA engine itself

**Rationale**: Policy library is based on OWASP Top 10, MCPSecBench, and known jailbreak patterns. New attacks require policy updates (see [Section 8](08-threat-evolution.md)).

### 5.7 Semantic Misuse of Allowed Tools

AgentMesh **does not** protect against:

1. **Business Logic Violations**: Using `send_email` legitimately but sending to wrong recipient or with incorrect content
2. **Contextual Misuse**: Calling `execute_sql` with syntactically valid but semantically harmful query (e.g., `DELETE FROM orders WHERE status='pending'` when user meant to cancel _their_ order, not _all_ orders)
3. **Parameter Value Abuse**: Using allowed tool with permitted arguments that happen to be malicious in specific business context
4. **Workflow Violations**: Executing tools in wrong order (e.g., charging payment before shipping confirmation)

**Rationale**: Policy engine analyzes argument structure and patterns (SQL keywords, path traversal, command injection), not business logic intent. Understanding "correct recipient" or "appropriate workflow" requires domain knowledge beyond what static policies can express.

**Example**:

```json
// AgentMesh ALLOWS (syntactically valid SQL)
{
  "name": "execute_sql",
  "arguments": { "query": "UPDATE users SET role='admin' WHERE id=123" }
}

// Attack scenario: User 123 should not be promoted, but policy can't know that
```

### 5.8 Extremely Obfuscated Payloads

AgentMesh **does not** protect against:

1. **Multi-Layer Encoding**: Payloads that chain multiple encoding schemes (e.g., `base64(hex(rot13(sql_injection)))`)
2. **Custom Ciphers**: Attacker-defined obfuscation not using standard encoding (XOR with custom key, custom base-N alphabets)
3. **Encoding Through Computation**: Payloads split across multiple tool calls that reconstruct malicious command via string operations
4. **Steganography**: Data hidden in benign-looking tool arguments (e.g., embedding SQL injection in image metadata passed to `analyze_image`)
5. **Polymorphic Encoding**: Attacks that mutate encoding per request to evade pattern detection

**Rationale**: Our policies use regex patterns to detect common obfuscation (URL encoding, Unicode normalization, base64, hex). Arbitrary custom obfuscation requires:

- Polyglot parsing (decode every possible encoding)
- Execution/symbolic analysis (expensive and fragile)
- Machine learning (requires training data for every custom cipher)

**Example**:

```python
# Detectable: URL-encoded SQL injection
"%53%45%4c%45%43%54%20*%20%46%52%4f%4d%20users"  # Blocked by ssrf_detection.rego

# NOT Detectable: Custom cipher
"uGn7dMq9pLx2eWk5zRj1vNm8cFt3"  # Decodes to SQL injection via attacker's cipher
```

**Mitigation**: Policies include multi-layer decoding (URL + base64 + hex), but coverage is finite. Defense-in-depth (input validation at MCP server) is essential.

### 5.9 Novel Attack Patterns (Zero-Days)

AgentMesh **does not** protect against:

1. **Undiscovered Attack Techniques**: Attacks not yet documented in OWASP, CVEs, or security research
2. **MCP Protocol Vulnerabilities**: Zero-day bugs in JSON-RPC handling, tool schema parsing, or error handling
3. **Emergent Attack Classes**: New categories that arise from future LLM capabilities (e.g., attacks specific to multimodal agents, agentic workflow engines)
4. **Adaptive Adversaries**: Attackers who probe policies via trial-and-error to discover gaps, then craft evasion techniques

**Rationale**: Policies are **manually engineered** based on known attack taxonomies (OWASP Top 10, MCPSecBench, jailbreak patterns from research). They are not learned from data and cannot generalize to never-before-seen techniques.

**Policy Lifecycle**:

```
Threat discovered → Engineer writes Rego → Deploy via ConfigMap → Monitor metrics
```

**Example**:

- **2021**: `log4j` RCE via JNDI injection → New policy added
- **2023**: ChatGPT prompt injection → `jailbreak_detection.rego` created
- **2025**: MCPSecBench released → `mcp_attacks.rego` added

**Gap Window**: Time between attack discovery and policy deployment is vulnerable period. See [Section 8](08-threat-evolution.md) for update timelines (same-day for critical, weekly for high-priority).

### 5.10 Timing and Side-Channel Attacks

AgentMesh **does not** protect against:

1. **Timing-Based Inference**: Extracting sensitive data by measuring policy evaluation latency differences
   - Example: Attacker probes `read_file` with different paths; longer evaluation time reveals file exists
2. **Resource-Based Inference**: Inferring secrets from CPU/memory usage patterns during OPA evaluation
   - Example: Complex regex matching causes CPU spike → reveals presence of specific pattern in data
3. **Error Message Leakage**: Extracting information from policy denial messages
   - Example: "SQL injection detected (UNION-based)" reveals which patterns system is checking
4. **Cache Timing**: Exploiting OPA prepared query cache to infer which policies are frequently triggered

**Rationale**: Implementing constant-time policy evaluation is impractical:

- Rego regex matching is variable-time (depends on input complexity)
- Error messages must be informative for debugging
- Cache optimization is essential for performance

**Current State**:

- No timing attack mitigations implemented
- Error messages include matched pattern for observability (`"matched_pattern": "UNION.*SELECT"`)
- OPA query cache is transparent (no timing isolation)

**Future Work**:

- Sanitize error messages in production (generic "policy violation" without specifics)
- Add constant-time padding to policy evaluation
- Implement rate limiting to prevent high-frequency probing

### 5.11 Denial of Service (DoS)

AgentMesh **does not** protect against:

1. **Request Flooding**: Attacker sends millions of `tools/call` requests to exhaust CPU/memory
   - Example: Jailbroken agent submits 10,000 req/sec → AgentMesh CPU maxes out
2. **Policy Explosion**: Crafting inputs that trigger exponential regex evaluation (ReDoS)
   - Example: `"UNION SELECT " + "A"*10000` causes catastrophic backtracking in regex
3. **Resource Exhaustion**: Filling disk with logs, metrics, or OPA policy bundles
   - Example: Verbose logging during attack generates 1GB/sec of JSON logs
4. **OPA Query Timeout Bypass**: Inputs that cause OPA evaluation to hang indefinitely

**Rationale**: Rate limiting and resource quotas are not yet implemented. Current focus is on correctness (block attacks) rather than availability.

**Planned Mitigations**:

- Per-agent rate limits (100 req/sec via Envoy or istio)
- OPA query timeouts (100ms max, return `deny` on timeout)
- Disk quotas for logs/metrics (rotate after 1GB)
- ReDoS-safe regex patterns (linear-time matching only)

### 5.12 Policy Poisoning and Supply Chain

AgentMesh **does not** protect against:

1. **Backdoored Policies**: Attacker injects malicious Rego code into policy files
   - Example: `allow { true }` policy that permits all requests
2. **Policy File Tampering**: Attacker modifies `.rego` files on disk or in ConfigMap
   - Example: Deletes `sql_injection.rego` from `policies/rego/` directory
3. **ConfigMap Compromise**: Attacker gains Kubernetes access and updates policy ConfigMap
   - Example: `kubectl edit configmap agentmesh-policies` to remove deny rules
4. **Unsigned Policy Updates**: Policies deployed without cryptographic signature verification

**Rationale**: AgentMesh assumes **trusted policy source** - the `policies/rego/` directory and ConfigMap are part of the trusted computing base (TCB). Defending against policy poisoning requires:

- Policy signing (in-toto, Sigstore)
- Immutable infrastructure (OPA policies baked into image)
- RBAC on ConfigMap (restrict `kubectl edit` access)
- Audit logs for policy changes

**Current State**: No policy signature verification implemented. Relies on Kubernetes RBAC and Pod Security Standards.

### 5.13 Data Poisoning and LLM Training Attacks

AgentMesh **does not** protect against:

1. **Training Data Poisoning**: Attacker compromises LLM training data to embed backdoors
   - Example: Fine-tuning GPT to ignore certain jailbreak attempts
2. **Model Weight Tampering**: Attacker modifies LLM model weights to bypass alignment
   - Example: Adversarial weight perturbation that causes model to output malicious tool calls
3. **Prompt Engineering Datasets**: Attacker poisons few-shot examples to mislead LLM
   - Example: Injecting malicious tool call examples into RAG retrieval database

**Rationale**: AgentMesh operates **post-training** - it assumes the LLM is already compromised (jailbroken) and enforces security at the infrastructure layer. Defending against training-time attacks requires:

- Secure model supply chain (ONNX signature verification)
- Data provenance tracking (Dataset Nutrition Labels)
- Adversarial training (robust fine-tuning)

**Key Assumption**: LLM is **untrusted but functional** - it may be malicious but still generates valid JSON-RPC tool calls. If LLM outputs garbage (not parseable JSON), AgentMesh denies by default.

### 5.14 Collusion and Multi-Agent Attacks

AgentMesh **does not** protect against:

1. **Cross-Agent Coordination**: Multiple compromised agents coordinating to bypass policies
   - Example: Agent A exfiltrates data to Agent B, which then sends external webhook
2. **Distributed Attack Chains**: Attack split across many agents to evade per-agent rate limits
   - Example: 10 agents each send 10 req/sec (100 total) to bypass 50 req/sec limit
3. **Timing-Based Collusion**: Agents synchronize requests to exploit race conditions
   - Example: Two agents simultaneously call `withdraw_funds` to exploit TOCTOU bug
4. **Agent-to-Agent Exploitation**: Compromised agent sends malicious input to another agent's tool response

**Rationale**: AgentMesh enforces policies **per-agent** in isolation. There is no cross-agent correlation or global rate limiting. Detecting collusion requires:

- Centralized policy decision point (contradicts sidecar isolation)
- Inter-agent communication monitoring (expensive)
- Behavioral analytics (machine learning, out of scope)

**Current State**: Sidecar architecture provides **isolation** (blast radius containment) but not **coordination** (collusion detection).

### 5.15 Lateral Movement After Sidecar Compromise

AgentMesh's blast radius containment (a smaller immediate blast radius than gateway architectures) **assumes no lateral movement** after an agent is compromised. If a compromised agent exfiltrates credentials or exploits trust relationships, the attacker can compromise other agents, bypassing sidecar isolation.

**Scenarios where lateral movement can occur**:

1. **Credential Exfiltration**:
   - Compromised agent reads shared API keys from environment variables or secret stores
   - Attacker uses stolen credentials to authenticate as other agents
   - Example: Jailbroken agent calls `read_file` on `/var/secrets/api-keys.json`, then uses stolen keys to invoke tools as different agent identities

2. **Shared Storage Access**:
   - Multiple agents have write access to same S3 bucket, database, or filesystem
   - Attacker writes backdoor payloads to shared storage that other agents execute
   - Example: Agent A writes malicious tool response to shared Redis cache; Agent B reads and executes it

3. **Agent-to-Agent Trust Relationships**:
   - Agents trust each other's tool outputs without validation
   - Compromised agent sends malicious data to another agent via inter-agent communication
   - Example: Trading agent trusts research agent's stock recommendations; attacker manipulates recommendations to trigger fraudulent trades

4. **Service Account Privilege Escalation**:
   - Agents share Kubernetes service account with overly permissive RBAC
   - Compromised agent uses service account to modify ConfigMaps, Secrets, or other agents' deployments
   - Example: Agent exploits `edit` permission to replace another agent's policy ConfigMap with `allow { true }`

**Mitigations** (defense-in-depth):

| Mitigation                                  | Impact                        | Implementation                                                                   |
| ------------------------------------------- | ----------------------------- | -------------------------------------------------------------------------------- |
| **Unique credentials per agent via SPIFFE** | Prevents credential reuse     | Each agent gets unique SPIFFE SVID; stolen credentials only affect single agent  |
| **Least privilege**                         | Limits lateral movement       | Per-agent RBAC, tool-specific permissions, read-only access by default           |
| **Secret rotation**                         | Reduces window of exposure    | Rotate SPIFFE SVIDs every 1 hour (default); API keys daily/weekly                |
| **Network segmentation**                    | Prevents inter-agent attacks  | Kubernetes NetworkPolicy blocks agent-to-agent traffic unless explicitly allowed |
| **Immutable infrastructure**                | Prevents backdoor persistence | Read-only filesystems, ephemeral containers, no SSH access                       |
| **Audit logging**                           | Detects lateral movement      | Log all SPIFFE authentications, cross-agent API calls, secret access             |

**Honest Claim**: AgentMesh provides a **smaller IMMEDIATE blast radius** than gateway architectures. However, this containment degrades if the attacker performs lateral movement via credential theft or trust exploitation.

**Current State**:

- Basic SPIFFE identity binding implemented (unique identities per agent)
- No credential rotation automation
- No NetworkPolicy templates for inter-agent isolation
- No cross-agent access monitoring

**Future Work** (see [Section 7](07-future-work.md)):

- Automated secret rotation via cert-manager + SPIRE
- Helm chart templates for NetworkPolicy enforcement
- SIEM integration for lateral movement detection
- Zero-trust agent-to-agent authentication (mutual TLS + policy validation)

### 5.16 Policy-Aware Adversary

AgentMesh assumes adversaries **do not** have access to OPA policy files. A sophisticated attacker with policy knowledge could craft targeted evasion attacks.

#### 5.16.1 Policy-Aware Adversary Model

**Assumption**: Attacker has **full access** to Rego policy files in `policies/rego/`:

- Reads policy source code (GitHub, ConfigMap inspection, leaked backups)
- Understands regex patterns, blocklists, and detection logic
- Knows which attack patterns are blocked and which gaps exist
- Can iteratively test and refine evasion techniques offline

**This is realistic** because:

- Policies may be open-source or leaked via insider threat
- ConfigMaps in Kubernetes are readable by cluster admins
- Trial-and-error probing can reverse-engineer policy logic
- Security-by-obscurity is not a valid defense assumption

#### 5.16.2 Evasion Strategies

A policy-aware adversary might attempt:

1. **Novel Encoding Schemes**:
   - Use obfuscation methods **not** covered by `decode_all()` helpers
   - Example: Custom base-N encoding, ROT13, XOR ciphers, steganography in benign JSON fields
   - **Why it works**: Policies use finite regex patterns, cannot decode arbitrary ciphers

2. **Semantic Attacks (Pattern Bypass)**:
   - Craft SQL injections that don't match known patterns (e.g., avoid `UNION` keyword, use stored procedures)
   - Use alternative command injection vectors not in blocklists (e.g., `${IFS}` instead of spaces)
   - **Why it works**: Signature-based detection cannot cover all semantic equivalents

3. **Slow/Distributed Attacks**:
   - Split attack across multiple tool calls below detection thresholds
   - Example: Exfiltrate data in 10-byte chunks via repeated `read_file` calls
   - **Why it works**: Per-call policies don't track stateful attack chains

4. **Polymorphic Payloads**:
   - Generate different obfuscation per request to evade pattern matching
   - Example: Randomize whitespace, case, or variable names in SQL injection
   - **Why it works**: Static regex may not normalize all variants

5. **Timing-Based Probing**:
   - Measure policy evaluation latency to infer which rules are triggered
   - Example: Send payloads with incremental complexity, detect when regex backtracking occurs
   - **Why it works**: No constant-time policy evaluation (see [Section 5.10](#510-timing-and-side-channel-attacks))

#### 5.16.3 Why AgentMesh Still Provides Value

**Despite policy visibility, AgentMesh raises attack cost significantly**:

1. **Raised Attack Cost**:
   - Attacker must invest significant effort to study policies and craft custom evasion
   - Most attackers use commodity exploits (OWASP patterns) which AgentMesh blocks
   - Bespoke evasion requires skilled adversaries (nation-state, APT groups)

2. **Forced to Use Less Effective Techniques**:
   - Avoiding blocked patterns limits attacker capabilities
   - Example: Cannot use `UNION SELECT` → must use blind SQL injection (slower, noisier)
   - Example: Cannot use `curl` → must use DNS exfiltration (lower bandwidth)

3. **Monitoring and Logging Capture Evasion Attempts**:
   - OPA denials log attack type and matched patterns (`agentmesh_policy_denials_total`)
   - Security teams can analyze denial logs to discover new attack variants
   - Iterative probing by adversary generates anomaly detection signals

4. **Policy Updates Can Outpace Attacker Adaptation**:
   - ConfigMap hot-reload enables same-day policy updates (see [Section 8.3](08-threat-evolution.md#83-update-frequency))
   - Security engineers add new patterns as soon as evasion is discovered
   - Attacker must continuously re-test after each policy update
   - **Update cadence**: Critical threats patched same-day, high-priority weekly

5. **Defense-in-Depth Layers Beyond AgentMesh**:
   - MCP server input validation catches semantic attacks AgentMesh misses
   - Network segmentation (NetworkPolicy) blocks exfiltration even if policy allows `http_request`
   - Audit logs provide forensic evidence for incident response

#### 5.16.4 Honest Limitations: What We Don't Stop

We **do not claim** to stop:

1. **Zero-Day Semantic Attacks**:
   - Novel attack techniques not yet documented in OWASP, CVEs, or security research
   - Example: New SQL injection variant using JSON path expressions (`$.user[?(@.role=='admin')]`)
   - **Why**: Policies are manually engineered from known attack taxonomies

2. **Perfect Obfuscation**:
   - Arbitrary custom ciphers or multi-layer encoding unknown to detection logic
   - Example: AES-encrypted payload with key negotiated via side channel
   - **Why**: Cannot decode arbitrary ciphers without key (halting problem)

3. **Adaptive Adversaries with Unlimited Resources**:
   - Attackers who can iteratively test thousands of evasion variants offline
   - Example: Fuzzing framework that generates 1M polymorphic SQL injections
   - **Why**: Finite policy complexity vs. unbounded attacker creativity

4. **Long-Term Persistent Threats**:
   - Attackers who study policies for months to find subtle gaps
   - Example: Discovering that `path_traversal.rego` doesn't normalize Unicode homoglyphs
   - **Why**: Security is a continuous arms race, not one-time deployment

**Key Principle**: AgentMesh provides **defense-in-depth**, not **perfect security**. It raises the bar significantly but does not eliminate determined adversaries.

#### 5.16.5 Mitigation Recommendations

For operators concerned about policy-aware adversaries:

1. **Do NOT Rely on Policy Secrecy**:
   - Assume policies are public (Kerckhoffs's principle)
   - Focus on correctness and completeness, not obscurity

2. **Implement Continuous Policy Improvement**:
   - Monitor `agentmesh_policy_denials_total` metrics for unusual patterns
   - Regularly update policies based on threat intelligence (OWASP, CVEs)
   - Run red team exercises to discover gaps before attackers do

3. **Defense-in-Depth**:
   - Combine AgentMesh with MCP server input validation
   - Use network segmentation (NetworkPolicy) for blast radius containment
   - Enable audit logging for forensic analysis

4. **Rate Limiting and Anomaly Detection**:
   - Implement per-agent rate limits to slow down iterative probing
   - Use behavioral analytics to detect unusual tool call sequences
   - Alert on high denial rates (possible evasion attempts)

5. **Consider Closed-Loop Learning** (Future Work):
   - Train ML models on denied requests to discover new attack patterns
   - Automatically generate Rego rules from clustered attack variants
   - See [Section 7](07-future-work.md) for research directions

---


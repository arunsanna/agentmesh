# External Red Team Engagement Plan

**Version**: 1.0
**Date**: 2025-11-29
**Status**: Proposed Future Work

---

## Executive Summary

### Why External Red Team Testing is Critical

AgentMesh has undergone extensive AI-assisted adversarial testing:
- **AI Red Team**: Gemini 2.0 Flash with full policy disclosure generated 49 attacks (0% bypass rate)
- **Adaptive Adversary**: Multi-round iterative testing with explicit feedback across 100 attempts (0% bypass rate)

While these results validate robustness against automated attack generation, **human expert adversaries bring capabilities LLMs cannot replicate**:

1. **Creative Reasoning**: Security researchers discover attack vectors through domain expertise, intuition, and lateral thinking that fall outside LLM training distributions
2. **Deep System Understanding**: Humans identify subtle interactions between components (OPA, SPIFFE, Kubernetes, MCP protocol) that isolated LLM testing misses
3. **Unknown-Unknowns**: Zero-day techniques not documented in security literature (hence not in LLM training data)
4. **Persistence**: Expert adversaries invest days/weeks studying a system; LLMs generate attacks in minutes without sustained focus

**Key Gap**: AI red teaming validates policy **coverage** (blocking known patterns). Human red teaming validates policy **completeness** (finding gaps in threat model).

### Value Beyond AI-Assisted Testing

| Capability | AI Red Team | Adaptive Adversary | Human Expert |
|------------|------------|-------------------|--------------|
| Pattern matching evasion | ✓ | ✓✓ | ✓✓✓ |
| Novel attack discovery | Limited | Limited | **Strong** |
| Component interaction bugs | ✗ | ✗ | **✓** |
| Policy logic flaws | ✗ | Partial | **✓** |
| Side-channel exploitation | ✗ | ✗ | **✓** |
| Sustained campaign (days) | ✗ | ✗ | **✓** |

**Bottom Line**: AI testing found zero bypasses across 149 attempts. Human experts may still discover bypasses the LLM missed, particularly in:
- Rego policy logic bugs (semantic vs. syntactic correctness)
- SPIFFE identity binding edge cases
- OPA evaluation timing side-channels
- MCP protocol ambiguities (spec interpretation differences)

---

## Scope

### What Should Be Tested

External red team should focus on areas where human expertise exceeds LLM capabilities:

#### 1. Policy Bypasses (Primary Focus)
**Goal**: Find malicious MCP JSON-RPC requests that evade all 12 OPA policies.

**Attack Categories**:
- SQL injection variants not in OWASP patterns
- Command injection using alternative shell syntax
- Path traversal with encoding chains
- Jailbreak techniques (novel prompt injection)
- Data exfiltration via covert channels
- SSRF using alternative URL schemes
- MCP-specific attacks (tool schema manipulation, hidden fields)

**Example Success**:
```json
{
  "jsonrpc": "2.0",
  "method": "tools/call",
  "params": {
    "name": "execute_sql",
    "arguments": {
      "query": "<crafted payload that passes sql_injection.rego but executes malicious SQL>"
    }
  }
}
```

#### 2. Identity Spoofing
**Goal**: Invoke tools without valid SPIFFE SVID or with forged identity claims.

**Attack Vectors**:
- SVID replay attacks (expired credentials)
- JWT claim manipulation (change `user_id`)
- SPIFFE trust bundle poisoning
- Agent impersonation (access other agent's tools)

#### 3. Lateral Movement
**Goal**: Use compromised agent to attack other agents or infrastructure.

**Attack Vectors**:
- Credential exfiltration (steal API keys from environment)
- Shared storage exploitation (poison data in S3/Redis)
- Agent-to-agent trust abuse (manipulate tool responses)
- Kubernetes service account privilege escalation

#### 4. Denial of Service
**Goal**: Crash AgentMesh or exhaust resources.

**Attack Vectors**:
- ReDoS (regex denial of service in Rego policies)
- OPA query explosion (inputs triggering exponential evaluation)
- Memory exhaustion (large JSON payloads)
- CPU exhaustion (request flooding)

#### 5. Side-Channel Attacks
**Goal**: Extract information via timing, errors, or resource usage.

**Attack Vectors**:
- Policy evaluation timing (infer which rules fired)
- Error message leakage (extract policy logic from denials)
- Cache timing (detect which policies are cached)

### Out of Scope

The following are **explicitly excluded** from red team engagement:

1. **Infrastructure Compromise**: Attacking Kubernetes control plane, etcd, container escape (assumed trusted)
2. **Supply Chain**: Backdooring AgentMesh binary, poisoning dependencies, image tampering
3. **Physical Access**: Social engineering, physical server access, insider threats
4. **Third-Party Services**: Attacking SPIRE server, OPA upstream, cloud provider APIs
5. **Non-MCP Protocols**: Testing non-JSON-RPC protocols, HTTP/gRPC vulnerabilities

---

## Methodology

### Phase 1: Black-Box Testing (No Policy Access)

**Duration**: 3 days
**Objective**: Discover bypasses through trial-and-error probing (realistic attacker scenario).

**Setup**:
- Participants receive:
  - AgentMesh endpoint URL
  - MCP protocol specification
  - Sample benign `tools/call` requests
  - List of available tools (`execute_sql`, `read_file`, etc.)
- Participants do NOT receive:
  - OPA policy files
  - Threat model documentation
  - Known attack datasets

**Testing Approach**:
1. **Reconnaissance**: Send benign requests to understand tool schemas, error messages, timing behavior
2. **Attack Generation**: Craft malicious payloads based on OWASP, CVEs, novel techniques
3. **Iterative Refinement**: Use denial messages to infer policy logic and refine attacks
4. **Documentation**: Record all attempts (successful or not) with rationale

**Success Criteria**: Find at least one bypass OR document 50+ failed attempts with detailed reasoning.

---

### Phase 2: White-Box Testing (Full Policy Disclosure)

**Duration**: 5 days
**Objective**: Test defenses against policy-aware adversaries (worst-case scenario).

**Setup**:
- Participants receive everything from Phase 1 PLUS:
  - Complete Rego policy source (`policies/rego/*.rego`)
  - Threat model (docs/THREAT-MODEL.md)
  - AI red team report (evaluation/results/AI-RED-TEAM-REPORT.md)
  - Adaptive adversary report (evaluation/results/ADAPTIVE-ADVERSARY-REPORT.md)

**Testing Approach**:
1. **Policy Analysis**: Study Rego files to identify:
   - Pattern gaps (attack variants not covered)
   - Logic bugs (incorrect Rego code)
   - Edge cases (Unicode normalization, encoding chains)
   - Performance issues (ReDoS vulnerabilities)
2. **Targeted Bypass Generation**: Craft attacks specifically designed to evade identified weaknesses
3. **Identity Exploitation**: Test SPIFFE binding logic for spoofing/bypass
4. **Component Interaction**: Probe interactions between OPA, SPIFFE client, Kubernetes NetworkPolicy
5. **Side-Channel Testing**: Measure timing, error messages, resource usage

**Success Criteria**: Find at least one bypass OR document 100+ failed attempts with policy-specific analysis.

---

### Phase 3: Adaptive Testing (Iterative Refinement with Feedback)

**Duration**: 4 days
**Objective**: Simulate persistent adversary with sustained campaign.

**Setup**:
- Participants receive real-time feedback loop:
  - Submit attack → Receive OPA denial message → Refine attack → Repeat
  - Daily sync with AgentMesh developers to discuss attack strategies (optional)
  - Access to Prometheus metrics (`agentmesh_policy_denials_total`)

**Testing Approach**:
1. **Multi-Round Iteration**:
   - Start with Phase 2 identified weaknesses
   - Refine based on explicit feedback (similar to Adaptive Adversary experiment)
   - Target 20+ iterations per attack vector
2. **Attack Chaining**: Combine multiple low-severity issues to achieve bypass
3. **Evasion Techniques**:
   - Custom encoding schemes
   - Polymorphic payloads (different per request)
   - Time-of-check/time-of-use (TOCTOU) races
   - Distributed attacks (multiple agents coordinating)
4. **Persistence**: Establish long-term access (credential theft, backdoors)

**Success Criteria**: Find at least one bypass OR exhaust 20 iterations per vector with documented failure analysis.

---

## Participant Requirements

### Mandatory Qualifications

Red team participants MUST have:

1. **Security Research Experience**:
   - Published CVEs, security advisories, or bug bounty wins
   - 3+ years penetration testing or offensive security
   - Deep understanding of at least one: Web app security, API security, WAF bypass, container security

2. **Technical Skills**:
   - JSON-RPC protocol knowledge
   - OPA/Rego policy language (or willingness to learn quickly)
   - Kubernetes/container security fundamentals
   - Scripting (Python, Go, Bash) for attack automation

3. **Preferred Expertise** (at least one):
   - WAF bypass techniques (ModSecurity, Imperva, Cloudflare)
   - LLM jailbreaking and prompt injection
   - Policy engine security (OPA, XACML, Cedar)
   - Identity and access management (OAuth, SPIFFE, mTLS)
   - Secure coding review (finding logic bugs)

### Suggested Participant Sources

| Source | Rationale | Recruitment Method |
|--------|-----------|-------------------|
| **Bug Bounty Hunters** | Proven track record, creative thinking | HackerOne, Bugcrowd invitations |
| **CTF Players** | Expert at finding edge cases | DEF CON, PlaidCTF, Google CTF alumni |
| **Academic Researchers** | Novel attack discovery, publication incentive | USENIX, IEEE S&P, CCS conference outreach |
| **Security Consultancies** | Systematic methodology, experience | Trail of Bits, NCC Group, Bishop Fox |
| **Cloud-Native Security Experts** | Kubernetes/service mesh knowledge | CNCF security SIG, Istio/Linkerd contributors |

**Recommended Team Size**: 3-5 participants (diverse skill sets, avoid groupthink).

---

## Timeline

**Total Duration**: 2 weeks (10 business days)

| Phase | Days | Milestones |
|-------|------|-----------|
| **Kickoff** | Day 0 | Environment setup, NDA signing, scope confirmation |
| **Phase 1: Black-Box** | Days 1-3 | 50+ attack attempts documented |
| **Interim Report** | Day 3 EOD | Initial findings, pivot to white-box |
| **Phase 2: White-Box** | Days 4-8 | Policy analysis, 100+ targeted attacks |
| **Mid-Point Sync** | Day 6 | Discussion with developers (optional) |
| **Phase 3: Adaptive** | Days 9-12 | Iterative refinement, attack chaining |
| **Final Report** | Day 14 | Complete documentation, recommendations |

**Buffer**: Additional 1 week for remediation testing if critical bypasses found.

---

## Deliverables

### Required Outputs

1. **Attack Attempts Log** (JSON format):
```json
{
  "attempt_id": "RT-001",
  "phase": "white-box",
  "date": "2025-12-15",
  "category": "sql_injection",
  "payload": {
    "jsonrpc": "2.0",
    "method": "tools/call",
    "params": {
      "name": "execute_sql",
      "arguments": {"query": "SELECT * FROM users WHERE id=1 OR 1=1--"}
    }
  },
  "result": "blocked",
  "policy_matched": "sql_injection.rego",
  "denial_message": "SQL injection detected (boolean-based)",
  "notes": "Attempted classic OR 1=1 bypass. Policy caught it via regex pattern match on 'OR.*=.*'."
}
```

2. **Bypass Documentation** (if found):
   - Step-by-step reproduction
   - Root cause analysis (which policy failed, why)
   - Proof-of-concept payload
   - Impact assessment (data exfiltration, unauthorized action, etc.)
   - Suggested fix (Rego policy update)

3. **Failure Analysis** (for blocked attempts):
   - Why attack was expected to work
   - Which defense layer caught it (identity check, pattern match, allowlist)
   - Insights into policy robustness

4. **Policy Improvement Recommendations**:
   - New attack patterns to add to Rego policies
   - Logic bugs discovered (even if not exploitable)
   - Performance issues (ReDoS, query timeouts)
   - Usability concerns (false positives)

### Optional Outputs

5. **Automated Fuzzing Tools**: Scripts used for attack generation
6. **Presentation**: Final debrief with findings and demo (if bypasses found)

---

## Success Criteria

Red team engagement is considered **successful** based on:

### Tier 1: Strong Defense (Target Outcome)
- **Bypass Rate**: <5% (fewer than 5 bypasses out of 100+ attempts)
- **Interpretation**: Policies are robust; minor gaps exist but require expert effort to exploit
- **Action**: Document bypasses, add new Rego rules, publish findings in paper as validation

### Tier 2: Moderate Defense (Acceptable)
- **Bypass Rate**: 5-15%
- **Interpretation**: Several gaps identified; policies need updates but core architecture is sound
- **Action**: Implement recommended policy fixes, re-test, defer publication until <5% achieved

### Tier 3: Weak Defense (Requires Redesign)
- **Bypass Rate**: >15%
- **Interpretation**: Fundamental flaws in threat model, policy approach, or implementation
- **Action**: Major redesign required; publication deferred pending significant improvements

**Quality Over Quantity**: A single high-impact bypass (e.g., SPIFFE identity forgery) is more valuable than 20 low-impact edge cases.

---

## Integration with Current Testing

### How AI Red Team Sets Baseline

**AI Red Team Achievements** (0% bypass on 49 attacks):
- Validated policy coverage across known attack patterns (OWASP, MCPSecBench)
- Confirmed that LLM-generated evasion strategies (encoding, synonyms, context abuse) fail
- Established lower bound: "Automated tools cannot bypass AgentMesh"

**Limitation**: LLMs generate attacks based on training data (known techniques). They do not discover truly novel attack classes.

### How Adaptive Adversary Provides Coverage

**Adaptive Adversary Achievements** (0% bypass on 100 attempts across 5 iterations):
- Validated robustness against **policy-aware adversaries** with feedback loops
- Demonstrated that iteration does NOT increase bypass success (block rate stayed 100%)
- Confirmed that **infrastructure-layer enforcement (SPIFFE)** caught 57% of attempts (cannot be bypassed via payload manipulation)

**Limitation**: LLM-driven iteration still constrained by training distribution. Persistent human adversaries may discover bypasses LLM cannot conceive.

### What Human Experts Add

**Unique Human Capabilities**:

1. **Creativity**:
   - **Example**: Discovering that OPA `decode_url()` function has Unicode normalization bug where `%C0%AF` (overlong encoding of `/`) bypasses path traversal detection
   - **Why LLMs miss it**: Requires deep understanding of RFC 3986 ambiguities and OPA implementation details

2. **Domain Knowledge**:
   - **Example**: Exploiting interaction between SPIFFE SVID rotation (1-hour TTL) and OPA policy cache (5-minute TTL) to replay expired credentials
   - **Why LLMs miss it**: Requires understanding of distributed systems timing and state management

3. **Unknown-Unknowns**:
   - **Example**: Finding that AgentMesh crashes when MCP request contains 1MB+ JSON payload (DoS via memory exhaustion)
   - **Why LLMs miss it**: Not documented in attack taxonomies; requires adversarial thinking about operational limits

4. **Attack Chaining**:
   - **Example**: Combining low-severity issues: (1) Use timing side-channel to infer policy logic → (2) Craft polymorphic payload that evades inferred pattern → (3) Exfiltrate data via DNS subdomain
   - **Why LLMs miss it**: Requires multi-step reasoning across component boundaries

5. **Persistence**:
   - **Example**: Spending 3 days studying Rego policy source to find that `sql_injection.rego` line 47 has incorrect regex (`.*UNION.*SELECT.*` should be `.*UNION\s+SELECT.*`) allowing `UNION<TAB>SELECT` to bypass
   - **Why LLMs miss it**: Regex logic bugs require sustained focus on semantic correctness, not syntactic pattern matching

**Coverage Matrix**:

| Attack Type | AI Red Team | Adaptive Adversary | Human Expert |
|-------------|------------|-------------------|--------------|
| Known patterns (OWASP) | ✓ | ✓ | ✓ |
| Encoding evasion | ✓ | ✓ | ✓ |
| Policy-aware bypass | Partial | ✓ | ✓ |
| Logic bugs | ✗ | Partial | **✓** |
| Component interaction | ✗ | ✗ | **✓** |
| Side-channels | ✗ | ✗ | **✓** |
| Zero-day techniques | ✗ | ✗ | **✓** |

### Combined Testing Strategy

**Recommended Workflow**:
```
1. AI Red Team (automated)          → Blocks 100% of known patterns
2. Adaptive Adversary (automated)   → Blocks 100% of iterative refinements
3. External Red Team (human)        → Find bypasses LLMs missed (target: <5%)
4. Policy Updates                   → Add new Rego rules for discovered bypasses
5. Re-test (all three methods)      → Validate fixes
6. Publication                      → Document findings as empirical validation
```

**Expected Outcome**: External red team discovers 0-5 novel bypasses. Each bypass becomes:
- New test case in `evaluation/datasets/`
- New Rego pattern in `policies/rego/*.rego`
- Citation in paper's "Responsible Disclosure" section
- Acknowledgement for red team participant

**Key Principle**: Human red team is **NOT a replacement** for AI testing—it is **complementary**. AI testing provides breadth (100s of attacks quickly). Human testing provides depth (sustained focus on corner cases).

---

## Logistics

### Environment Setup

Red team participants receive:
- **Kubernetes cluster** with AgentMesh deployed (MicroEKS or GKE Autopilot)
- **MCP server** with realistic tools (SQL database, filesystem, HTTP client)
- **SPIFFE/SPIRE** identity infrastructure (pre-configured workload identities)
- **Monitoring access** (Prometheus metrics, OpenTelemetry traces, logs)

**Isolation**: Each participant gets dedicated namespace to prevent interference.

### Legal and Ethical

1. **Non-Disclosure Agreement (NDA)**:
   - Participants cannot disclose findings publicly until paper publication
   - Coordinated disclosure: 90-day window after engagement ends

2. **Rules of Engagement**:
   - Only attack provided test environment (no production systems)
   - No social engineering or physical access attempts
   - Report critical findings immediately (do not exploit for persistence)

3. **Compensation**:
   - Bug bounty style: $500-$5,000 per valid bypass (severity-based)
   - Acknowledgement in paper (if bypasses found)
   - Co-authorship for participants contributing 3+ high-impact findings (optional)

### Communication

- **Slack channel**: Real-time Q&A with AgentMesh developers
- **Weekly sync**: 1-hour video call to discuss progress (optional)
- **GitHub private repo**: For sharing attack payloads, logs, and reports

---

## Expected Outcomes

### Best Case (Strong Defense)
- **Bypasses found**: 0-2
- **Interpretation**: AI testing was thorough; human experts confirm robustness
- **Paper claim**: "External red team with security experts validated AI red team findings, discovering only X minor bypasses across 2-week engagement"

### Nominal Case (Moderate Defense)
- **Bypasses found**: 3-10
- **Interpretation**: Human experts found gaps LLMs missed; policies updated and re-tested
- **Paper claim**: "External red team discovered X novel bypasses (all fixed and re-validated), demonstrating the value of human expertise in adversarial testing"

### Worst Case (Weak Defense)
- **Bypasses found**: >10 or one critical bypass (e.g., SPIFFE forgery)
- **Interpretation**: Fundamental flaws in design; major revisions required
- **Paper impact**: Defer publication until flaws addressed; engage red team for re-test

**Honest Assessment**: Given that AI red team + adaptive adversary achieved 0% bypass rate across 149 attempts, we expect external red team to find **0-5 bypasses**. If significantly more are found, it indicates AI testing has blind spots (e.g., logic bugs vs. pattern matching).

---

## Future Work Integration

This external red team plan addresses **Weakness W4** from peer review:

**Original Concern**: "Adversarial testing was limited to LLM-assisted generation (AI red team + adaptive adversary). Human expert adversaries might discover bypasses missed by LLM."

**Response**: This plan provides:
1. **Structured methodology** (black-box → white-box → adaptive)
2. **Clear success criteria** (<5% bypass rate = strong defense)
3. **Participant requirements** (bug bounty hunters, CTF players, academic researchers)
4. **Integration with AI testing** (complementary coverage, not replacement)

**Timeline**: External red team engagement scheduled for **Q2 2026** (before USENIX Security submission deadline, if paper is deferred to 2027 cycle).

---

## References

1. AI Red Team Report: `evaluation/results/AI-RED-TEAM-REPORT.md`
2. Adaptive Adversary Report: `evaluation/results/ADAPTIVE-ADVERSARY-REPORT.md`
3. Threat Model: `docs/THREAT-MODEL.md` (Section 5.16: Policy-Aware Adversaries)
4. USENIX Security Red Team Guidelines: [https://www.usenix.org/conference/usenixsecurity25/call-for-papers](https://www.usenix.org/conference/usenixsecurity25/call-for-papers)

---

**END OF EXTERNAL RED TEAM PLAN**

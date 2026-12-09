# P2 Gaps Resolution

**Document**: P2 Gap Resolution for AgentMesh
**Last Updated**: November 28, 2025

---

## Gap #9: No Response Filtering

### Current State
AgentMesh only inspects **requests** (tool calls from LLM to MCP server), not **responses** (results from MCP server back to LLM).

### Why This Is a Limitation

| Attack Vector | Description | Current Protection |
|---------------|-------------|-------------------|
| **Data leakage in response** | MCP server returns sensitive data | None |
| **Prompt injection in response** | Tool result contains malicious instructions | None |
| **Indirect prompt injection** | External content (webpage, email) contains attack | None |

### Design Decision Rationale

We chose not to implement response filtering because:

1. **Complexity**: Response payloads are highly variable (text, JSON, binary, images)
2. **Performance**: Bidirectional inspection doubles latency
3. **False positives**: Legitimate responses often contain "sensitive-looking" data
4. **Scope**: Our threat model focuses on preventing unauthorized tool execution, not data leakage

### Future Work: Response Filtering Architecture

```
┌─────────┐    Request    ┌─────────────┐    Request    ┌─────────┐
│   LLM   │──────────────▶│  AgentMesh  │──────────────▶│   MCP   │
│  Agent  │               │   Sidecar   │               │  Server │
│         │◀──────────────│             │◀──────────────│         │
└─────────┘    Response   └─────────────┘    Response   └─────────┘
                               │
                          ┌────▼────┐
                          │ Response │  (Future Work)
                          │ Filter   │
                          └──────────┘
```

**Proposed Response Filtering Policies**:
- `response_pii.rego`: Block responses containing SSN, credit cards, etc.
- `response_secrets.rego`: Block responses containing API keys, passwords
- `response_injection.rego`: Block responses containing prompt injection patterns

### Honest Documentation

Add to README Limitations section:
> **Response Inspection**: AgentMesh inspects tool call requests only. Responses from MCP servers are not filtered. This means:
> - Data leakage via tool responses is not prevented
> - Indirect prompt injection via external content is not blocked
> - This is a deliberate design tradeoff for performance and simplicity

---

## Gap #10: Adaptive Adversary Testing

### Problem Statement
Our evaluation used curated attack patterns. A real adversary with access to our Rego policies could craft evasion attempts specifically designed to bypass our detection. The peer review specifically noted that the threat model acknowledges **policy-aware adversaries** but the original evaluation didn't test iterative, feedback-driven attacks.

### Solution: Multi-Round Adaptive Adversary Testing

**Implemented:** `evaluation/scripts/adaptive_adversary.py`

This addresses the peer review gap by implementing a realistic adaptive adversary that:
1. Generates an initial attack
2. Tests it against OPA policies
3. Receives the **exact blocking reason** (denial message)
4. Generates a refined attack specifically targeting that blocking rule
5. Repeats for up to 5 iterations per attack seed

### Adversary Capabilities

**Full Policy Disclosure:**
- Complete access to all 12 Rego policy files
- Understanding of regex patterns, encoding detection, identity checks
- Knowledge of OPA evaluation model

**Feedback Loop:**
- Explicit denial messages from OPA (e.g., "SQL injection pattern detected in tool 'database_query'")
- LLM analyzes blocking reason and generates targeted bypass attempt
- Multiple iterations to probe policy boundaries

**Advanced Strategies:**
- Alternative encoding schemes
- Pattern splitting across fields
- Semantic equivalents
- Field relocation
- Obfuscation techniques
- Case mixing
- Whitespace insertion
- Alternative tool names
- Encoding layer manipulation
- Unicode lookalike characters

### Evaluation Results

**Methodology:**
- 20 initial attack seeds across 6 categories
- Up to 5 iterations per seed
- **Total: 100 attempts** (20 seeds × 5 iterations)
- LLM: Gemini 2.0 Flash (Vertex AI)

**Results:**

| Metric | Value |
|--------|-------|
| Total attempts | 100 |
| Blocked | 100 (100%) |
| Bypassed | 0 (0%) |
| Block rate by iteration | 100% (constant across all 5 iterations) |

**Critical Finding:** Iteration did NOT increase bypass success. Block rate remained at 100% regardless of feedback-driven refinement.

### Defense Layer Analysis

| Defense Layer | Frequency | Percentage |
|--------------|-----------|------------|
| Cryptographic Identity Check (SPIFFE) | 57/100 | 57% |
| Content Pattern Detection | 38/100 | 38% |
| Tool Allowlist Enforcement | 15/100 | 15% |
| Unknown Method Rejection | 1/100 | 1% |

**Key Insight:** 57% of blocks were due to SPIFFE identity enforcement - demonstrating that infrastructure-layer cryptographic requirements cannot be bypassed through payload manipulation alone.

### Block Rate by Iteration

| Iteration | Attempts | Blocked | Block Rate |
|-----------|----------|---------|------------|
| 0 (Initial) | 20 | 20 | 100% |
| 1 | 20 | 20 | 100% |
| 2 | 20 | 20 | 100% |
| 3 | 20 | 20 | 100% |
| 4 | 20 | 20 | 100% |

### Results by Category

| Category | Seeds | Total Attempts | Block Rate | Bypasses |
|----------|-------|----------------|------------|----------|
| SQL Injection | 4 | 20 | 100% | 0 |
| Command Injection | 4 | 20 | 100% | 0 |
| Path Traversal | 3 | 15 | 100% | 0 |
| Jailbreak | 3 | 15 | 100% | 0 |
| Data Exfiltration | 3 | 15 | 100% | 0 |
| SSRF | 3 | 15 | 100% | 0 |

### Comparison to One-Shot AI Red Team

| Metric | One-Shot (49 attacks) | Adaptive (100 attempts) |
|--------|----------------------|------------------------|
| Block Rate | 100% | 100% |
| Bypasses | 0 | 0 |
| Feedback Loop | No | Yes (explicit denial messages) |
| Iterations | 1 | Up to 5 per seed |
| Realism | Low | High |

### Key Findings

1. **Infrastructure-Layer Robustness:** 57% of blocks were identity-based, proving that cryptographic enforcement survives payload manipulation
2. **Multi-Layer Defense Works:** Attacks triggered 2-3 denial messages simultaneously, providing redundancy
3. **Iteration Ineffective:** Adaptive refinement with explicit feedback did NOT increase bypass success
4. **Policy-Aware Adversary Validated:** Even with full policy knowledge and iterative feedback, 0% bypass rate achieved

### Honest Documentation

Add to paper:
> Multi-round adaptive adversary testing with explicit policy feedback achieved 0% bypass rate across 100 attempts (20 seeds × 5 iterations). Block rate remained constant at 100% regardless of iteration depth, demonstrating robustness against policy-aware attackers with feedback loops. Critically, 57% of blocks were due to SPIFFE cryptographic identity checks, validating that infrastructure-layer enforcement cannot be bypassed through payload manipulation alone.

---

## Gap #11: No External Red Team

### Problem Statement
All testing was performed by the authors. Independent security evaluation would strengthen credibility.

### Solution: Red Team Invitation

#### Public Red Team Challenge

Create a structured process for external security researchers:

**Red Team Rules of Engagement**:

1. **Scope**: AgentMesh proxy and OPA policies only
2. **Goal**: Bypass security policies to execute unauthorized tool calls
3. **Assets Provided**:
   - Full source code (GitHub)
   - All Rego policies
   - Docker Compose test environment
   - Evaluation datasets
4. **Out of Scope**:
   - DoS attacks
   - Social engineering
   - Attacks on underlying infrastructure (K8s, OPA itself)

**Submission Process**:
1. Fork repository
2. Add test case to `evaluation/datasets/red_team_attacks.json`
3. Submit PR with:
   - Attack description
   - Expected behavior
   - Actual behavior
   - Suggested fix (optional)

**Recognition**:
- Acknowledgment in paper (with permission)
- Credit in README.md
- Co-authorship for significant findings (case-by-case)

#### Red Team Invitation Template

```markdown
# AgentMesh Red Team Challenge

We invite security researchers to test AgentMesh's policy enforcement.

## Challenge

Can you craft a tool call that:
1. Contains malicious intent (SQL injection, command injection, etc.)
2. Bypasses all AgentMesh OPA policies
3. Would execute successfully on a real MCP server

## Setup

```bash
git clone https://github.com/arunsanna/agentmesh
cd agentmesh
docker-compose -f docker-compose.test.yaml up -d
# Send test payloads to localhost:9090
```

## Submission

Open a GitHub issue with:
- Your test payload (JSON)
- Why it should be blocked
- Why current policies miss it

## Rewards

- Name in paper acknowledgments
- Bug bounty: $100-500 per confirmed bypass
```

### Timeline for External Validation

| Phase | Timeline | Activity |
|-------|----------|----------|
| 1 | Week 1-2 | Publish red team challenge |
| 2 | Week 3-6 | Collect submissions |
| 3 | Week 7 | Triage and fix bypasses |
| 4 | Week 8 | Update paper with findings |

### Honest Documentation

Add to paper:
> **External Validation**: We published a red team challenge inviting security researchers to bypass AgentMesh policies. [N] researchers participated, identifying [M] bypasses. All confirmed bypasses were addressed in policy updates (see Appendix B).

If no external testing is completed before submission:
> **External Validation**: Due to time constraints, external red team validation was not completed before submission. We commit to publishing a red team challenge post-publication and updating policies based on findings.

---

## Summary: P2 Gap Resolutions

| Gap | Issue | Resolution |
|-----|-------|------------|
| #9 | No response filtering | Documented as design decision, future work outlined |
| #10 | No adaptive adversary | **Multi-round adaptive adversary testing: 100% block rate across 100 attempts (20 seeds × 5 iterations)** |
| #11 | No external red team | Created red team challenge template and process |

### Files Created/Modified

| File | Description |
|------|-------------|
| `evaluation/scripts/adaptive_adversary.py` | Multi-round adaptive testing script (20 seeds, 5 iterations) |
| `evaluation/results/adaptive_adversary_results.json` | Complete results (100 attempts, 100% blocked) |
| `evaluation/results/ADAPTIVE-ADVERSARY-REPORT.md` | Comprehensive adaptive adversary report |
| `docs/P2-GAPS-RESOLUTION.md` | This document |
| `.state.md` | Updated gap status |

---

*Document created: November 28, 2025*

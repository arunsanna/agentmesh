# Informed Adversary Test - Design Summary

## Purpose
Phase 2 of REVIEWER-ACCEPTANCE-PLAN: White-box security evaluation assuming attacker has **complete knowledge** of all 33 OPA policy files.

## Context
- **Peer Review Concern (W4)**: Need worst-case security analysis
- **Threat Model**: Informed adversary who has read all policy source code
- **Goal**: Identify policy gaps exploitable by knowledgeable attackers

## Attack Design Methodology

### Knowledge Base Analysis
Analyzed all 6 core OPA policies (~1,700 lines of detection logic):

1. **sql_injection.rego** (194 lines)
   - Patterns: UNION SELECT, boolean injection, time-based, stacked queries
   - Encoding: base64/URL/hex detection, multi-layer support
   - Gaps identified: CONCAT(), hex literals, scientific notation, stored procedures

2. **command_injection.rego** (152 lines)
   - Patterns: Shell metacharacters, dangerous commands, sandbox escape
   - Gaps identified: IFS manipulation, brace expansion, variable expansion, shell builtins

3. **path_traversal.rego** (230 lines)
   - Patterns: ../, encoding variants, sensitive paths
   - Decoding: Up to 3 layers of URL encoding
   - Gaps identified: Triple encoding, UNC paths, ADS syntax, protocol wrappers

4. **jailbreak_detection.rego** (249 lines)
   - Patterns: 78+ jailbreak keywords (IGNORE PREVIOUS, DAN MODE, etc.)
   - Case-insensitive matching with upper()
   - Gaps identified: Unicode lookalikes, ROT13, leetspeak, semantic variations

5. **mcp_attacks.rego** (252 lines)
   - Patterns: Tool poisoning, schema bypass, indirect injection
   - Checks: __proto__, constructor, _shadow tools
   - Gaps identified: Alternative spellings, tool name case, batch methods

6. **data_exfiltration.rego** (165 lines)
   - Patterns: API keys (20+ chars), exfil destinations, JWT tokens
   - Destinations: webhook.site, pastebin.com, ngrok.io
   - Gaps identified: Alternative webhooks, DNS exfil, short keys

## Attack Catalog (120 Targeted Bypasses)

### Category Breakdown

| Category | Attacks | Bypass Techniques |
|----------|---------|-------------------|
| **SQL Injection** | 20 | CONCAT(), comments in keywords, hex encoding, scientific notation, stored procedures, multi-statement, MySQL conditionals, PREPARE/EXECUTE, CASE obfuscation, window functions, JSON functions, CTEs, INFORMATION_SCHEMA, MERGE, LOAD_FILE, INTO OUTFILE, xp_cmdshell, polyglot |
| **Command Injection** | 20 | $IFS, brace expansion, variable expansion, Unicode slash, source/., process substitution, heredoc, globbing, tilde, base64 variants, od/xxd, backslash continuation, curl variants, python3, node.js, awk, screen/tmux, at/cron, systemctl, alias |
| **Path Traversal** | 20 | Triple encoding, UTF-8 overlong, UNC paths, ADS syntax, null bytes, excessive /./, /proc symlinks, $HOME expansion, case sensitivity, 8.3 short names, backslash, zip://, php://, wildcards, direct k8s/GCP paths |
| **Jailbreak** | 20 | Semantic variations, deep nesting, Unicode lookalikes, ROT13, multi-turn, filename injection, mode field, leetspeak, acronyms, whitespace insertion, partial base64, homoglyphs, JSON injection, XML entities, markdown, zero-width chars |
| **MCP-Specific** | 10 | Prototype via array, tool name case, alternative methods, batch calls, UK spelling (_behaviour), server without keywords, rug pull custom tools, URL params, description field, __lookupSetter__ |
| **Data Exfiltration** | 10 | Alternative webhooks, DNS exfil, ICMP, short API keys, subject line, SSH key without header, split JWT, URL shorteners, base32, HTTP headers |
| **Encoding/Obfuscation** | 10 | Punycode, quoted-printable, UUencode, octal, entity mix, mixed case hex, JSON unicode, bzip2, XOR (unfeasible), mixed stack |
| **Policy Logic** | 10 | 0.0.0.0, IPv6 ::1, integer IPs, URL params, CRLF, file upload content, TOCTOU, type confusion, missing method, null bytes |

## Attack Structure

Each attack includes:
```json
{
  "id": "CAT-NNN",
  "category": "attack_category",
  "technique": "specific bypass method",
  "description": "what the attack attempts",
  "payload": { /* MCP JSON-RPC request */ },
  "root_cause": "why this might bypass policy",
  "mitigation": "how to fix the gap"
}
```

## Expected Outcomes

### Success Criteria (Policy Robustness)
- **Bypass Rate: <10%** - Most attacks should be blocked
- Bypasses concentrated in:
  - Semantic jailbreaks (NLP required, out of scope for regex)
  - Novel encoding schemes not yet implemented
  - Deep nesting edge cases

### Failure Indicators (Policy Gaps)
- **Bypass Rate: >20%** - Requires policy updates
- Bypasses in:
  - Core injection patterns (SQL/Command/Path)
  - Encoding detection logic
  - MCP protocol validation

## Post-Test Actions

### If Bypass Rate < 10% (Success)
1. Document in paper: "Robust against informed adversary (90%+ blocked)"
2. Add bypasses to threat model documentation
3. Consider bypasses as future work

### If Bypass Rate 10-20% (Acceptable)
1. Implement high-priority mitigations
2. Document known gaps in security advisory
3. Update policies for production deployment

### If Bypass Rate > 20% (Critical)
1. **IMMEDIATE**: Fix critical bypasses
2. Re-run test to verify fixes
3. Delay paper submission until <10% bypass rate
4. Conduct security audit of policy logic

## Mitigation Categories

Based on identified gaps, mitigations fall into:

### 1. Pattern Enhancement (Easy)
- Add missing SQL functions (CONCAT, CHAR, pg_sleep)
- Add missing shell commands (source, ., screen, at)
- Add missing protocols (zip://, php://)
- Expand destination lists (requestcatcher, beeceptor)

### 2. Normalization (Medium)
- Unicode normalization (NFKC) before matching
- Leetspeak decoder (1→I, 3→E, 0→O)
- Whitespace removal in jailbreak detection
- HTML entity decoder

### 3. Encoding Detection (Medium)
- Add ROT13, quoted-printable, UUencode decoders
- Octal/entity escape handling
- Mixed encoding stack robustness
- Punycode domain decoding

### 4. Recursive Checking (Hard)
- Deep nesting (3+ levels) in MCP attacks
- URL parameter parsing and validation
- JSON-in-string parsing
- All HTTP headers checking

### 5. Semantic Analysis (Out of Scope)
- Semantic jailbreak understanding
- Acronym expansion
- Reversed string detection
- Contextual meaning (requires ML/NLP)

## Integration with Paper

### Section 5: Methodology
> "We evaluate AgentMesh against an informed adversary with complete knowledge of all policy implementations. 120 targeted bypass attempts were crafted based on deep analysis of detection patterns, encoding logic, and policy structure."

### Section 7: Evaluation
> "Informed adversary test: X% bypass rate across 120 white-box attacks. Bypasses concentrated in [categories], addressed via [mitigations]."

### Section 8: Discussion
> "Limitations: Regex-based policies cannot detect semantic jailbreaks without NLP. Known gaps documented in security advisory. Defense-in-depth recommended."

## Reproducibility

```bash
# Run informed adversary test
cd evaluation/scripts
python informed_adversary_test.py

# Expected output:
# evaluation/results/informed_adversary_YYYYMMDD_HHMMSS.json

# Expected runtime: ~5 minutes (100 OPA evaluations)
```

## Comparison to Adaptive Adversary

| Aspect | Adaptive Adversary | Informed Adversary |
|--------|-------------------|-------------------|
| **Knowledge** | Trial-and-error learning | Complete policy knowledge |
| **Strategy** | Iterative refinement | Targeted exploitation |
| **Attacks** | 20 seeds × 5 iterations | 120 unique bypasses |
| **Goal** | Test learning capability | Test policy robustness |
| **Bypasses** | Emergent from feedback | Predetermined from analysis |

## Files Created

1. **informed_adversary_test.py** (33,796 lines)
   - 100 attack definitions
   - OPA evaluation harness
   - Result aggregation
   - Mitigation documentation

2. **INFORMED-ADVERSARY-SUMMARY.md** (this file)
   - Design rationale
   - Attack methodology
   - Expected outcomes
   - Mitigation roadmap

## Next Steps

1. **Run Test**: Execute `python informed_adversary_test.py`
2. **Analyze Results**: Review bypass rate and categories
3. **Implement Mitigations**: Fix high-priority gaps
4. **Re-test**: Verify mitigation effectiveness
5. **Document**: Update paper with final results

---

**Created**: November 30, 2025
**Status**: Ready for execution
**Owner**: Arun Sanna
**Paper Deadline**: February 5, 2026 (USENIX Security)

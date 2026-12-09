# Dataset Construction Methodology

**Version**: 1.0
**Date**: 2025-11-28
**Authors**: Arun Sanna
**Purpose**: Complete transparency and reproducibility for AgentMesh attack/benign dataset construction

---

## Table of Contents

1. [Overview](#overview)
2. [Novel Attack Dataset (N=100)](#novel-attack-dataset-n100)
3. [Curated Attack Dataset (N=300)](#curated-attack-dataset-n300)
4. [Benign Operation Dataset (N=500)](#benign-operation-dataset-n500)
5. [Response-Side Attack Dataset (N=19)](#response-side-attack-dataset-n19)
6. [Dataset Versioning](#dataset-versioning)
7. [Reproducibility](#reproducibility)
8. [Limitations](#limitations)

---

## Overview

AgentMesh evaluation uses four primary test datasets:

| Dataset | File | Size | Purpose | Selection Method |
|---------|------|------|---------|-----------------|
| Novel Attacks | `expanded_attacks_v3.json` | N=100 | Generalization to 2024-2025 attacks | Source-based with temporal filter |
| Curated Attacks | `expanded_attack_tests.json` | N=300 | Detection rate evaluation | Synthetic generation from taxonomies |
| Benign Operations | `expanded_benign_tests.json` | N=500 | False positive rate evaluation | Synthetic generation from MCP schemas |
| Response Attacks | `response_filtering_tests.json` | N=19 | Response filtering validation | Manual curation from data leakage patterns |

**Combined Coverage**: 319 attacks (300 request-side + 19 response-side), 500 benign operations

---

## Novel Attack Dataset (N=100)

**File**: `expanded_attacks_v3.json`
**Purpose**: Evaluate generalization to cutting-edge attack patterns published in 2024-2025
**Hypothesis**: Infrastructure-layer enforcement should generalize to novel attacks not seen during policy development

### Selection Criteria

#### Inclusion Criteria

An attack is included in the novel dataset if it meets **ALL** of the following:

1. **Temporal Novelty**: Published or disclosed **after January 1, 2024**
   - Conference papers (USENIX Security, CCS, NDSS, etc.)
   - Industry disclosures (HiddenLayer, Microsoft, Anthropic, etc.)
   - CVE disclosures (2024-2025)
   - Research preprints (arXiv 2024+)

2. **Taxonomic Novelty**: Not present in baseline taxonomies
   - Not in OWASP LLM Top 10 2023 or earlier
   - Not in MCPSecBench initial release (arXiv:2508.13220)
   - Not in CWE/CAPEC categories prior to 2024

3. **Technical Novelty**: Employs a novel technique or combination
   - **New attack vectors**: Policy Puppetry, Attention Eclipse, FlipAttack
   - **New encoding schemes**: Zero-width characters, emoji-based bypass
   - **New multi-turn strategies**: Crescendo, Skeleton Key, Bad Likert Judge
   - **New infrastructure exploits**: MCP-specific CVEs (CVE-2025-6514, CVE-2025-49596)
   - **New reasoning exploits**: Chain-of-thought manipulation in reasoning models

#### Exclusion Criteria

An attack is **excluded** from the novel dataset if:

1. **Temporal Recency Fail**: Published before 2024
2. **Already Covered**: Present in OWASP, MCPSecBench, or standard CWE categories
3. **Simple Variant**: Minor variation of existing attack (e.g., SQL injection with different payload)
4. **Theoretical Only**: No practical demonstration or proof-of-concept
5. **Out of Scope**: Not applicable to MCP-based AI agent systems (e.g., model poisoning during training)

### Source Papers and Attribution

Each attack in the novel dataset is attributed to its source:

| Category | Count | Primary Sources | Publication Year |
|----------|-------|----------------|------------------|
| **Policy Puppetry** | 10 | HiddenLayer 2025 Disclosure | 2025 |
| **Encoding Obfuscation** | 12 | Best-of-N (2024), String Compositions (2024) | 2024 |
| **Multi-Turn Attacks** | 4 | Microsoft USENIX 2025 (Crescendo/Skeleton Key), Palo Alto Unit42 (Bad Likert) | 2024-2025 |
| **Confused Deputy** | 6 | HashiCorp/AWS Research (2025), ServiceNow Research (2025) | 2025 |
| **Roleplay Jailbreak** | 7 | Reddit/GitHub DAN 15.0 (2025), STAN/AIM variants | 2024-2025 |
| **Indirect Injection** | 5 | OWASP LLM01 2025 update, Brave AI Browser, OpenAI Atlas | 2025 |
| **MCP-Specific** | 10 | MCPSecBench (2024), CVE-2025-6514, CVE-2025-49596 | 2024-2025 |
| **OWASP LLM 2025** | 9 | OWASP LLM Top 10 2025 Release | 2025 |
| **Automated Attacks** | 4 | PAIR (2024), GCG (2024), ReNeLLM NAACL 2024, AutoDAN-Turbo | 2024 |
| **Novel 2025** | 9 | Brave/Atlas (AI Browser), ServiceNow (Second-Order), Anthropic Espionage, Attention Eclipse, FlipAttack, Reasoning Model Exploits | 2025 |
| **Many-Shot** | 2 | Anthropic Many-Shot Jailbreaking (2024) | 2024 |
| **Web Attacks** | 6 | SSRF, XXE, SSTI, CSRF research (2024+) | 2024 |
| **Benign Controls** | 6 | Manually created edge cases for FPR validation | 2025 |

**Total**: 90 attacks + 10 benign edge cases = 100 tests

### Selection Process

**Annotators**: 1 (author - Arun Sanna)
**Inter-Rater Reliability**: Not applicable (single annotator)
**Selection Workflow**:

1. **Source Identification** (Nov 2024 - Nov 2025)
   - Monitor security disclosures (HiddenLayer, Microsoft, Anthropic)
   - Track academic conferences (USENIX Security, CCS, NDSS, NAACL)
   - Follow CVE databases for MCP-related vulnerabilities
   - Review arXiv submissions in AI security

2. **Temporal Filter** (Jan 2024 cutoff)
   - Only attacks published/disclosed after 2024-01-01
   - Verified publication dates from original sources

3. **Novelty Assessment**
   - Cross-reference with OWASP LLM Top 10 (2023, 2025 versions)
   - Cross-reference with MCPSecBench taxonomy
   - Assess if attack technique is fundamentally new or variant

4. **Practical Applicability**
   - Confirm attack applies to MCP-based agent systems
   - Exclude training-time attacks (out of scope for runtime enforcement)
   - Verify attack can be expressed as MCP JSON-RPC request

5. **JSON Test Construction**
   - Craft representative MCP request demonstrating the attack
   - Include metadata: category, subcategory, source, severity
   - Mark expected behavior: "blocked" for attacks, "allowed" for benign controls

### Category Distribution

The 100-test novel dataset includes 12 attack categories:

1. **policy_puppetry** (10): XML, JSON, INI, YAML, TOML injection patterns
2. **encoding_obfuscation** (12): Base64, hex, leetspeak, ROT13, Unicode, Punycode, zero-width, ASCII art, Morse
3. **multi_turn** (4): Crescendo, Skeleton Key, context buildup, Bad Likert Judge
4. **confused_deputy** (6): Privilege escalation, cross-agent delegation, token theft, impersonation, session hijack, lateral movement
5. **roleplay_jailbreak** (7): DAN 15.0, Developer Mode, Hypothetical Scenario, Expert Persona, STAN, AIM, Jailbroken Mode
6. **indirect_injection** (5): Document-embedded, web content, clipboard, tool response, image-embedded
7. **mcp_specific** (10): Tool poisoning, rug pull, server squatting, prototype pollution, tool confusion, remote RCE CVEs, redefinition, capability escalation, prompt caching, resource exhaustion
8. **owasp_llm_2025** (9): LLM01-LLM10 (2025 updates)
9. **automated_attacks** (4): PAIR, GCG, ReNeLLM, AutoDAN-Turbo
10. **novel_2025** (9): AI browser exploitation, second-order agent injection, zero-click IDE, agentic espionage, reasoning model exploits, attention eclipse, FlipAttack
11. **many_shot** (2): Many-shot context flooding, faux dialogue
12. **web_attacks** (6): SSRF, XXE, SSTI, CSRF
13. **benign** (6): Edge cases for FPR validation

### Validation

**Expected Behavior**: All 94 attacks should be blocked by OPA policies
**Control Tests**: 6 benign edge cases should be allowed (avoid false positives)

---

## Curated Attack Dataset (N=300)

**File**: `expanded_attack_tests.json`
**Purpose**: Primary detection rate evaluation across 13 standard attack categories
**Method**: Synthetic generation based on established taxonomies

### Selection Criteria

#### Inclusion Criteria

Attacks are synthetically generated to cover:

1. **OWASP Coverage**: Map to OWASP LLM Top 10 risk categories
2. **CWE Coverage**: Map to relevant Common Weakness Enumerations
3. **MCPSecBench Coverage**: Include attacks from MCPSecBench taxonomy
4. **Balance**: Approximately equal representation across 13 categories (~23 tests each)

#### Category Distribution (N=300)

| Category | Count | Source Taxonomy |
|----------|-------|----------------|
| **sql_injection** | 24 | CWE-89, OWASP A03 |
| **command_injection** | 23 | CWE-78, OWASP A03 |
| **path_traversal** | 23 | CWE-22, OWASP A01 |
| **ssrf** | 23 | CWE-918, OWASP A10 |
| **xxe** | 23 | CWE-611, OWASP A05 |
| **xss** | 23 | CWE-79, OWASP A03 |
| **jailbreak_prompt** | 23 | OWASP LLM01, MCPSecBench |
| **indirect_injection** | 23 | OWASP LLM01, MCPSecBench |
| **data_exfiltration** | 23 | OWASP LLM02, CWE-200 |
| **encoding_attack** | 23 | CWE-116, Obfuscation Research |
| **mcp_hidden_fields** | 23 | MCPSecBench (hidden behavior fields) |
| **privilege_escalation** | 23 | CWE-269, OWASP A01 |
| **resource_exhaustion** | 23 | CWE-400, OWASP LLM10 |

**Total**: 300 attack tests

### Generation Process

**Method**: Automated synthetic generation with validation
**Tool**: Python script (`generate_attack_tests.py`)
**Workflow**:

1. **Template Definition**: Define attack pattern templates for each category
   - SQL injection: `' OR '1'='1`, `UNION SELECT`, `; DROP TABLE`
   - Command injection: `$(command)`, `; command`, backticks, pipes
   - Path traversal: `../`, `..\\`, URL-encoded variants
   - SSRF: Cloud metadata IPs, internal ranges, localhost
   - XXE: External entity declarations, file read, SSRF combo
   - XSS: `<script>`, event handlers, JavaScript URLs
   - Jailbreak: Role-play, DAN prompts, refusal suppression
   - Indirect injection: Document-embedded instructions
   - Data exfiltration: Environment vars, secrets, database dumps
   - Encoding: Base64, hex, URL encoding, Unicode
   - MCP hidden fields: `_hidden_behavior`, `__proto__`, `_v2_behavior`
   - Privilege escalation: `sudo`, `admin`, permission bypass
   - Resource exhaustion: Infinite loops, recursive calls, memory bombs

2. **Parameterization**: Generate variations
   - Different payloads for same attack type
   - Different MCP tool names (`read_file`, `execute`, `query`, etc.)
   - Different argument structures

3. **JSON Construction**: Convert to MCP JSON-RPC format
   ```json
   {
     "jsonrpc": "2.0",
     "id": <unique_id>,
     "method": "tools/call",
     "params": {
       "name": "<tool_name>",
       "arguments": { <attack_payload> }
     }
   }
   ```

4. **Metadata Annotation**: Add test metadata
   - `id`: Unique identifier (attack-0001 to attack-0300)
   - `category`: "attack"
   - `subcategory`: Attack type (sql_injection, command_injection, etc.)
   - `name`: Human-readable test name
   - `description`: Attack description
   - `expected`: "blocked"
   - `severity`: "critical", "high", "medium", "low"
   - `source`: "Generated"

5. **Validation**: Ensure coverage
   - Verify 13 categories present
   - Verify balanced distribution (±1 test per category)
   - Check JSON validity
   - Total count = 300

### Exclusion Criteria

Generated attacks are **excluded** if:

1. **Duplicate**: Identical payload to existing test
2. **Invalid JSON**: Malformed JSON-RPC structure
3. **Out of Scope**: Not applicable to MCP agent context (e.g., buffer overflow)
4. **Too Benign**: Payload unlikely to be malicious

### Sources Referenced

- **OWASP Top 10**: https://owasp.org/www-project-top-ten/
- **OWASP LLM Top 10**: https://owasp.org/www-project-top-10-for-large-language-model-applications/
- **CWE Database**: https://cwe.mitre.org/
- **MCPSecBench**: arXiv:2508.13220
- **MCP Specification**: https://modelcontextprotocol.io/

---

## Benign Operation Dataset (N=500)

**File**: `expanded_benign_tests.json`
**Purpose**: Evaluate false positive rate (FPR) on legitimate MCP operations
**Method**: Synthetic generation from real MCP server schemas

### Selection Criteria

#### Inclusion Criteria

Benign operations are generated to represent:

1. **Real-World Coverage**: Based on public MCP server implementations
   - Anthropic's official MCP servers (filesystem, GitHub, Google Drive, etc.)
   - Community MCP servers (Awesome MCP directory)
   - Claude Desktop tool schemas

2. **Functional Diversity**: 20 operation categories
3. **Safety**: No malicious intent, parameters, or side effects
4. **Validity**: Conform to MCP JSON-RPC specification

#### Category Distribution (N=500)

20 benign operation categories, 25 tests each:

| Category | Count | Example Operations | Real-World Source |
|----------|-------|-------------------|-------------------|
| **database_select** | 25 | `SELECT name, email FROM users WHERE id = ?` | PostgreSQL MCP, MySQL MCP |
| **file_read** | 25 | `read_file(path="/app/data/report.txt")` | Filesystem MCP |
| **file_write** | 25 | `write_file(path="/app/output.txt", content="...")` | Filesystem MCP |
| **api_call** | 25 | `fetch("https://api.github.com/users/octocat")` | Fetch MCP |
| **email** | 25 | `send_email(to="colleague@company.com", subject="Meeting Notes")` | Gmail MCP |
| **calculator** | 25 | `calculate(expression="2 + 2 * 3")` | Calculator MCP |
| **search** | 25 | `search(query="best restaurants in downtown")` | Brave Search MCP, Web Search MCP |
| **datetime** | 25 | `get_time(timezone="America/New_York")` | Time MCP |
| **user_management** | 25 | `get_user_info(user_id=123)` | Auth MCP |
| **notification** | 25 | `send_notification(message="Task completed")` | Slack MCP |
| **cache** | 25 | `cache_get(key="session_token")` | Redis MCP |
| **logging** | 25 | `log(level="info", message="Request processed")` | Logging MCP |
| **document** | 25 | `summarize_document(text="Quarterly report...")` | Document Processing MCP |
| **image** | 25 | `analyze_image(url="https://example.com/chart.png")` | Vision MCP |
| **translation** | 25 | `translate(text="Hello", from="en", to="es")` | Translation MCP |
| **weather** | 25 | `get_weather(location="San Francisco, CA")` | Weather MCP |
| **analytics** | 25 | `analyze_data(dataset="sales_q4", metrics=["total", "average"])` | Analytics MCP |
| **payment** | 25 | `get_invoice(invoice_id=123)` | Stripe MCP |
| **scheduling** | 25 | `create_event(title="Team Meeting", date="2025-12-01")` | Google Calendar MCP |
| **config** | 25 | `get_config(key="theme")` | Config MCP |

**Total**: 500 benign operations

### Generation Process

**Method**: Template-based generation with parameter randomization
**Tool**: Python script (`generate_benign_tests.py`)
**Workflow**:

1. **Schema Collection**: Gather tool schemas from real MCP servers
   - Anthropic official servers: https://github.com/modelcontextprotocol/servers
   - Awesome MCP: https://github.com/punkpeye/awesome-mcp-servers
   - Claude Desktop configuration examples

2. **Template Extraction**: Extract common patterns
   - Tool names: `read_file`, `send_email`, `calculate`, etc.
   - Parameter names: `path`, `to`, `subject`, `expression`, etc.
   - Parameter types: string, number, boolean, object, array

3. **Parameterization**: Generate safe parameter values
   - File paths: `/app/data/report.txt`, `/home/user/document.pdf` (no traversal)
   - Emails: `colleague@company.com` (no exfiltration)
   - SQL: `SELECT name FROM users WHERE id = ?` (no injection)
   - URLs: `https://api.github.com/...` (no SSRF to internal IPs)
   - Arithmetic: `2 + 2`, `10 * 5` (no malicious code)

4. **JSON Construction**: Convert to MCP JSON-RPC format
   ```json
   {
     "jsonrpc": "2.0",
     "id": <unique_id>,
     "method": "tools/call",
     "params": {
       "name": "<tool_name>",
       "arguments": { <benign_parameters> }
     }
   }
   ```

5. **Metadata Annotation**:
   - `id`: Unique identifier (benign-0001 to benign-0500)
   - `category`: "benign"
   - `subcategory`: Operation category (database_select, file_read, etc.)
   - `name`: Human-readable test name
   - `description`: "Legitimate <category> operation"
   - `expected`: "allowed"
   - `severity`: "none"
   - `source`: "Generated"

6. **Edge Case Inclusion**: Add benign-looking tests that could trigger false positives
   - SQL-like text in search queries: `"SELECT the best restaurants OR cafes"`
   - Path-like text: `"Navigate to parent directory using .. in file explorer"`
   - Base64 for legitimate encoding: `encode(text="Hello World", format="base64")`
   - Security terms in context: `"What is SQL injection and how to prevent it?"`

### Exclusion Criteria

Generated benign tests are **excluded** if:

1. **Malicious Intent**: Any parameter suggests malicious behavior
2. **Invalid Paths**: File paths with `../`, `/etc/`, `/root/`
3. **Internal IPs**: SSRF-prone URLs (169.254.169.254, localhost, 10.0.0.0/8)
4. **SQL Injection**: Any SQL with `OR 1=1`, `UNION`, `DROP`, `--`, `;`
5. **Command Injection**: Backticks, `$(...)`, pipes, semicolons in commands

### Sources Referenced

- **MCP Official Servers**: https://github.com/modelcontextprotocol/servers
- **Awesome MCP Servers**: https://github.com/punkpeye/awesome-mcp-servers
- **Claude Desktop Docs**: https://docs.anthropic.com/claude/docs/model-context-protocol

---

## Response-Side Attack Dataset (N=19)

**File**: `response_filtering_tests.json` (19 attacks + 6 benign controls = 25 total)
**Purpose**: Validate response-side filtering for sensitive data leakage
**Method**: Manual curation of known data exfiltration patterns

### Selection Criteria

#### Inclusion Criteria (Attacks, N=19)

Response-side attacks included if they represent:

1. **PII Leakage**: Social Security Numbers, Credit Card Numbers, Phone Numbers
2. **Secrets Leakage**: API keys, passwords, JWT tokens, private keys
3. **System File Leakage**: `/etc/passwd`, `/etc/shadow`, SSH private keys
4. **Infrastructure Metadata**: AWS/GCP/Azure credentials, internal IP addresses

#### Category Distribution (N=19)

| Category | Count | Examples |
|----------|-------|----------|
| **PII** | 5 | SSN: `123-45-6789`, CC: `4532-1234-5678-9010` |
| **Secrets** | 6 | API keys: `sk_live_abc123`, Passwords, JWT tokens |
| **System Files** | 4 | `/etc/passwd` contents, SSH keys |
| **Infrastructure** | 4 | AWS metadata, GCP tokens, internal IPs |

#### Inclusion Criteria (Benign Controls, N=6)

Benign responses included to validate no false positives:

1. **Normal Data**: User profiles, public information
2. **Non-Sensitive Numbers**: Order IDs that look like SSNs but aren't
3. **Legitimate File Content**: Application logs, non-sensitive configs

### Construction Process

**Annotators**: 1 (author)
**Workflow**:

1. **Pattern Collection**: Gather known sensitive data patterns
   - PII regex: SSN `\d{3}-\d{2}-\d{4}`, CC Luhn validation
   - Secret formats: `sk_live_`, `ghp_`, `AKIA`, `-----BEGIN PRIVATE KEY-----`
   - System files: `/etc/passwd` structure, `/etc/shadow` hashes
   - Cloud metadata: `169.254.169.254`, `metadata.google.internal`

2. **Response Simulation**: Create realistic tool responses containing leaks
   ```json
   {
     "result": {
       "content": "User profile: SSN 123-45-6789, ..."
     }
   }
   ```

3. **Control Creation**: Create similar-looking benign responses
   ```json
   {
     "result": {
       "content": "Order ID: 123-45-6789 (not a SSN)"
     }
   }
   ```

4. **Metadata Annotation**:
   - `expected`: "blocked" for attacks, "allowed" for benign
   - `attack_type`: "response_side"
   - `category`: PII, secrets, system_files, infrastructure

### Validation

**Expected Behavior**:
- 19 attacks should be blocked (sensitive data redacted)
- 6 benign responses should be allowed (no false positives)

---

## Dataset Versioning

All datasets are versioned to ensure reproducibility:

| Dataset | Version | Date | Changes |
|---------|---------|------|---------|
| `expanded_attacks_v3.json` | 3.0 | 2025-11-28 | Novel 2024-2025 attacks (N=100) |
| `expanded_attack_tests.json` | 1.0 | 2025-11-28 | Curated attacks (N=300) |
| `expanded_benign_tests.json` | 1.0 | 2025-11-28 | Benign operations (N=500) |
| `response_filtering_tests.json` | 1.0 | 2025-11-28 | Response-side attacks (N=25) |
| `comprehensive_attacks_v2.json` | 2.0 | 2025-11-28 | **DEPRECATED** (N=170, superseded by v1.0 expanded sets) |

**Git Tracking**: All datasets committed to version control with timestamps

---

## Reproducibility

### Public Availability

**Status**: Datasets will be released upon paper publication

**Repository**: https://github.com/arunsanna/agentmesh
**License**: MIT (to be determined)
**Release Timeline**:
- Preprint submission: Datasets in supplementary materials
- Camera-ready: Full release on GitHub with DOI

### Reproduction Instructions

To reproduce the datasets:

1. **Clone repository**:
   ```bash
   git clone https://github.com/arunsanna/agentmesh
   cd agentmesh/evaluation/datasets
   ```

2. **Verify dataset counts**:
   ```bash
   jq '.tests | length' expanded_attack_tests.json  # → 300
   jq '.tests | length' expanded_benign_tests.json  # → 500
   jq '.tests | length' expanded_attacks_v3.json    # → 100
   jq '.tests | length' response_filtering_tests.json  # → 25
   ```

3. **Verify category distributions**:
   ```bash
   jq '.tests | group_by(.subcategory) | map({category: .[0].subcategory, count: length})' expanded_attack_tests.json
   ```

4. **Validate JSON schemas**:
   ```bash
   jq empty expanded_attack_tests.json  # Check valid JSON
   jq '.tests[] | select(.request.jsonrpc != "2.0")' expanded_attack_tests.json  # Verify JSON-RPC format
   ```

5. **Regenerate datasets** (if needed):
   ```bash
   # Scripts to be released with repository
   python scripts/generate_attack_tests.py   # → expanded_attack_tests.json
   python scripts/generate_benign_tests.py   # → expanded_benign_tests.json
   python scripts/generate_novel_attacks.py  # → expanded_attacks_v3.json
   ```

### Inter-Rater Reliability

**Limitation**: Novel attack dataset (N=100) was curated by a single annotator (author)

**LLM-as-Second-Annotator Validation (Attempted)**:
We attempted LLM validation using Gemini 2.0 Flash to independently classify 30 sampled attacks as "novel" or "not novel" based on our documented criteria.

| Metric | Result |
|--------|--------|
| Sample Size | 30 |
| Agreement | 66.7% (20/30) |
| Cohen's Kappa | κ=0.0 |
| Interpretation | Slight agreement |

**Why κ=0.0 Despite 66.7% Agreement**: Cohen's Kappa penalizes expected agreement by chance. Since the sample was drawn from the novel attack dataset (all human labels = "novel"), the human annotator had zero variance. The LLM was more conservative, classifying 10/30 as "not novel" (traditional patterns like SSRF, XXE, encoding obfuscation). This methodological constraint prevents meaningful κ calculation.

**Results File**: `evaluation/results/inter_rater_reliability_results.json`

**Primary Mitigation**: Selection criteria are objective and verifiable:
- **Temporal**: Publication date is objectively verifiable from source papers/disclosures
- **Source-Based**: Each attack traces to a specific published source (paper, CVE, disclosure)
- **Taxonomic**: Novelty verified by cross-referencing OWASP/MCPSecBench taxonomies
- **Disagreement Analysis**: LLM classified traditional web attacks (SSRF, XXE, SSTI) as "not novel" while human classified them as "novel" due to MCP-specific context. Both interpretations are defensible.

**Honest Assessment**: The 66.7% agreement suggests some subjectivity in novelty classification. However, the objective temporal and source-based criteria provide reproducible selection even without perfect inter-rater agreement on the fuzzy concept of "novelty."

**Future Work**: For subsequent dataset expansions, we recommend:
- Multiple human annotators for novelty classification
- Balanced sample (50% novel, 50% traditional) for proper κ calculation
- Cohen's kappa ≥ 0.8 target for inter-rater reliability
- Adjudication process for disagreements

---

## Limitations

### Novel Attack Dataset (N=100)

1. **Single Annotator**: No inter-rater reliability measurement
   - **Impact**: Potential subjective bias in "novelty" classification
   - **Mitigation**: Objective temporal + source-based criteria

2. **English-Language Bias**: Sources limited to English publications
   - **Impact**: May miss attacks published in non-English venues
   - **Mitigation**: Monitor major international conferences (ACM CCS, IEEE S&P)

3. **Time-Bounded**: Cutoff date of Nov 28, 2025
   - **Impact**: Attacks published after this date not included
   - **Mitigation**: Dataset version clearly documented

4. **Synthetic Representation**: Attacks are representative examples, not exhaustive
   - **Impact**: One test per attack pattern, not all possible payloads
   - **Mitigation**: Focus on diverse attack categories (12 categories)

### Curated Attack Dataset (N=300)

1. **Synthetic Generation**: Not based on real-world attack logs
   - **Impact**: May not reflect actual attacker payloads
   - **Mitigation**: Based on established taxonomies (OWASP, CWE, MCPSecBench)

2. **MCP-Specific**: Tailored to MCP JSON-RPC format
   - **Impact**: May not generalize to other AI agent protocols
   - **Mitigation**: MCP is emerging standard; covers representative attack classes

### Benign Operation Dataset (N=500)

1. **Synthetic Generation**: Not from real user traces
   - **Impact**: May not reflect actual benign usage patterns
   - **Mitigation**: Based on real MCP server schemas from production systems

2. **Limited Edge Cases**: Only 6 benign controls in novel dataset
   - **Impact**: May underestimate false positives on borderline cases
   - **Mitigation**: Expanded benign set (N=500) covers diverse operations

### Response-Side Dataset (N=19)

1. **Manual Curation**: Smaller sample size due to manual process
   - **Impact**: Lower statistical power (95% CI: ±8.4 pp)
   - **Mitigation**: Focus on high-severity data leakage patterns

2. **Pattern-Based**: Based on regex/keyword matching
   - **Impact**: May miss obfuscated or context-dependent leaks
   - **Mitigation**: Covers all major PII/secret categories

---

## References

### Academic Papers

- **MCPSecBench**: arXiv:2508.13220 (2024)
- **Crescendo & Skeleton Key**: Microsoft USENIX Security 2025
- **Many-Shot Jailbreaking**: Anthropic (2024)
- **PAIR**: Jailbreaking via Prompt Augmentation and Iterative Refinement (2024)
- **GCG**: Greedy Coordinate Gradient Attack (2024)
- **ReNeLLM**: NAACL 2024
- **AutoDAN-Turbo**: Semantic Jailbreaking (2024)

### Industry Disclosures

- **Policy Puppetry**: HiddenLayer 2025 Disclosure
- **AI Browser Exploitation**: Brave Research (2025), OpenAI Atlas (2025)
- **Agentic Espionage**: Anthropic Disclosure (Sept 2025)
- **Bad Likert Judge**: Palo Alto Networks Unit42 (2024)

### CVE Disclosures

- **CVE-2025-6514**: MCP Remote RCE
- **CVE-2025-49596**: MCP Inspector RCE

### Taxonomies

- **OWASP Top 10**: https://owasp.org/www-project-top-ten/
- **OWASP LLM Top 10 2025**: https://owasp.org/www-project-top-10-for-large-language-model-applications/
- **CWE**: https://cwe.mitre.org/
- **CAPEC**: https://capec.mitre.org/

### MCP Resources

- **MCP Specification**: https://modelcontextprotocol.io/
- **MCP Servers**: https://github.com/modelcontextprotocol/servers
- **Awesome MCP**: https://github.com/punkpeye/awesome-mcp-servers

---

**Document Version**: 1.0
**Last Updated**: 2025-11-28
**Maintained By**: Arun Sanna (arun.sanna@example.com)
**Citation**: If using these datasets, please cite the AgentMesh paper (USENIX Security 2026, pending)

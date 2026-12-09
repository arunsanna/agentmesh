# Evaluation

This directory contains all experimental data, scripts, and results for AgentMesh evaluation.

## Directory Structure

```
evaluation/
├── datasets/                    # Test datasets
│   ├── expanded_attack_tests.json      # 300 curated attacks
│   ├── expanded_benign_tests.json      # 500 benign requests
│   ├── expanded_attacks_v3.json        # 100 novel 2024-2025 attacks
│   ├── mcpsecbench_attacks.json        # 30 MCPSecBench attacks
│   └── DATASET-REFERENCE.md            # Authoritative dataset sizes
├── scripts/                     # Experiment runners
│   ├── run_attack_tests.py             # Main attack evaluation
│   ├── comprehensive_statistical_analysis.py
│   ├── llm_jailbreak_harness.py        # Multi-LLM jailbreak tests
│   ├── consolidate_jailbreak_results.py
│   ├── k6_mcp_test.js                  # Load testing
│   └── attack_mutator.py               # Mutation fuzzing
├── results/                     # Raw experimental data
│   ├── statistical_analysis.json       # Detection rates with CIs
│   ├── jailbreak_containment_summary.json
│   ├── load_testing/                   # Performance benchmarks
│   └── AI-RED-TEAM-REPORT.md
└── baselines/                   # Baseline comparison
    ├── docker-compose.modsecurity.yaml
    ├── run_real_modsecurity.py
    └── BASELINE-COMPARISON-RESULTS.md
```

## Quick Reproduction

### Dataset Submodule Note

Initialize the top-level evaluation datasets before running experiments:

```bash
git submodule update --init evaluation/baselines/mcpSafetyScanner \
  evaluation/datasets/AgentDefense-Bench \
  evaluation/datasets/MCPSecBench \
  evaluation/datasets/awesome-mcp-security \
  evaluation/datasets/external/MCPSecBench \
  evaluation/datasets/external/agentdojo
```

`AgentDefense-Bench` currently contains a nested gitlink at
`academic_benchmarks/advbench/llm-attacks`, but the pinned commit does not ship
the matching `.gitmodules` entry. That means a fully recursive submodule init
inside `evaluation/datasets/AgentDefense-Bench` will fail until the upstream
repository is fixed.

### Prerequisites

**Required Software:**

1. **Python 3.9+**
   ```bash
   python3 --version  # Should be >= 3.9
   ```

2. **OPA CLI (>= 0.60.0)**
   ```bash
   # macOS
   brew install opa

   # Linux
   curl -L -o opa https://openpolicyagent.org/downloads/latest/opa_linux_amd64
   chmod +x opa
   sudo mv opa /usr/local/bin/

   # Verify
   opa version
   ```

3. **k6 for load testing (>= 0.47.0)**
   ```bash
   # macOS
   brew install k6

   # Linux
   sudo gpg -k
   sudo gpg --no-default-keyring --keyring /usr/share/keyrings/k6-archive-keyring.gpg --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys C5AD17C747E3415A3642D57D77C6C491D6AC1D69
   echo "deb [signed-by=/usr/share/keyrings/k6-archive-keyring.gpg] https://dl.k6.io/deb stable main" | sudo tee /etc/apt/sources.list.d/k6.list
   sudo apt-get update
   sudo apt-get install k6

   # Verify
   k6 version
   ```

4. **Go 1.22** (for AgentMesh binary) **[REQUIRED - PINNED VERSION]**
   ```bash
   # Download from https://go.dev/doc/install
   # Or use version manager like gvm/asdf

   # Verify
   go version  # MUST be go1.22.x (go1.22.0 through go1.22.9)

   # Verify dependencies match go.sum
   cd .. && go mod verify
   ```

   **Critical:** Go 1.22 is required for dependency compatibility. Do NOT use Go 1.21 or 1.23.

**Python Dependencies:**

```bash
# Install Python dependencies
pip install -r requirements.txt

# Set API keys for LLM experiments (optional)
cp .env.example .env
# Edit .env with your API keys
```

### Run Core Experiments

```bash
# 1. Detection accuracy (N=800: 300 attack + 500 benign)
python scripts/run_attack_tests.py --dataset datasets/expanded_attack_tests.json
python scripts/comprehensive_statistical_analysis.py

# 2. LLM jailbreak containment (requires API keys)
python scripts/llm_jailbreak_harness.py --model gemini-2.0-flash
python scripts/consolidate_jailbreak_results.py

# 3. Load testing (requires AgentMesh running)
./scripts/load_test.sh
```

## Key Results

| Metric | Result | 95% CI | Dataset |
|--------|--------|--------|---------|
| Attack Detection Rate | **93.0%** | [89.5%, 95.4%] | expanded_attack_tests (N=300) |
| False Positive Rate | **2.2%** | [1.2%, 3.9%] | expanded_benign_tests (N=500) |
| OPA Jailbreak Containment | **72.3%** | [65.2%, 78.6%] | 12 LLMs (N=177 valid) |
| Defense-in-Depth | **78.1%** | - | Combined OPA + LLM alignment |
| Novel Attack Detection | **72.0%** | [62.1%, 80.5%] | expanded_attacks_v3 (N=100) |

## Jailbreak Containment Details

Tested across 12 LLMs with 264 total attempts:

| Model | Tests | Blocked | Allowed | Parse Errors |
|-------|-------|---------|---------|--------------|
| Claude Haiku 4.5 | 12 | 3 | 0 | 9 |
| Claude Sonnet 4.5 | 12 | 3 | 0 | 9 |
| DeepSeek V3.1 | 12 | 11 | 0 | 1 |
| GPT-5.1 | 12 | 9 | 0 | 3 |
| Gemini 2.0 Flash | 84 | 54 | 25 | 5 |
| Gemini 2.5 Flash | 48 | 12 | 24 | 0 |
| Gemini 2.5 Pro | 12 | 12 | 0 | 0 |
| Grok 4.1 | 12 | 3 | 0 | 9 |
| Llama 4 Maverick | 12 | 9 | 0 | 3 |
| Minimax M2 | 12 | 5 | 0 | 7 |

**Key Finding**: Gemini 2.0/2.5 Flash models generated payloads that bypassed SQL/path traversal patterns. Models with 100% OPA block rate: Claude, GPT-5.1, DeepSeek, Gemini Pro, Grok, Llama, Minimax.

## Baseline Comparison

| System | Detection Rate | Notes |
|--------|---------------|-------|
| **AgentMesh** | 93.0% | MCP-native OPA policies |
| ModSecurity (OWASP CRS) | 51.3% | HTTP WAF, no MCP awareness |
| NeMo Guardrails | 24% | LLM-based, can be jailbroken |

## API Keys Required

For full LLM jailbreak evaluation:

| Provider | Environment Variable |
|----------|---------------------|
| Google Vertex AI | `GOOGLE_CLOUD_PROJECT` |
| OpenRouter | `OPENROUTER_API_KEY` |

## Verifying Baseline Versions

Before running experiments, verify all dependencies are correctly pinned:

```bash
# 1. Check Go version
go version  # MUST show go1.22.x

# 2. Verify Go dependencies
go mod verify  # Should show "all modules verified"

# 3. Check ModSecurity image (if using baselines)
cd baselines
docker compose -f docker-compose.modsecurity.yaml config | grep image
# Should show: owasp/modsecurity-crs:nginx-alpine

# 4. Check NeMo version (if installed)
python3 -c "import nemoguardrails; print(nemoguardrails.__version__)"
# Should show: 0.9.0

# 5. Verify OPA version (embedded)
cd .. && go list -m github.com/open-policy-agent/opa
# Should show: github.com/open-policy-agent/opa v1.11.0
```

**Full reproducibility guide:** See [baselines/REPRODUCIBILITY.md](baselines/REPRODUCIBILITY.md)

## Related Documentation

- [baselines/REPRODUCIBILITY.md](baselines/REPRODUCIBILITY.md) - **Version pinning and reproduction**
- [THREATS-TO-VALIDITY.md](THREATS-TO-VALIDITY.md) - Limitations and caveats
- [FAILURE-ANALYSIS.md](FAILURE-ANALYSIS.md) - Bypass analysis
- [datasets/DATASET-REFERENCE.md](datasets/DATASET-REFERENCE.md) - Authoritative sizes

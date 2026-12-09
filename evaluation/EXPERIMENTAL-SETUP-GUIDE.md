# Experimental Setup Guide: Addressing Reviewer Feedback

This guide documents the experimental setup for two remaining reviewer feedback items:

1. **Inter-Annotator Validation Expansion** (2.5% → 10%+)
2. **Llama Guard 3 Baseline Comparison**

## Prerequisites

```bash
# Install Python dependencies
cd evaluation
pip install -r requirements.txt

# Additional for Llama Guard
pip install together  # or: pip install replicate
```

---

## Experiment 1: Inter-Annotator Validation

### Background

Reviewer feedback noted that our inter-annotator agreement validation covers only 2.5% of the dataset (50 samples). Security paper standards recommend 10%+ coverage (200+ samples) for reliable reliability estimates.

### Current State

- **Primary annotation**: Single researcher, objective criteria (SQL keywords, shell metacharacters, etc.)
- **Validation subset**: 50 samples (25 attack, 25 benign)
- **Cohen's κ**: 0.92 (95% CI [0.84, 1.00])
- **Coverage**: 2.5% (acknowledged limitation in paper)

### Experimental Protocol

#### Step 1: Generate Annotation Tasks (10% Sample)

```bash
cd evaluation/scripts

# Generate 10% stratified sample (min 200 samples)
python inter_annotator_validation.py --generate --sample-pct 10

# Output: ../results/annotation_tasks.json
```

This creates an annotation task file with:
- Randomized sample IDs (blinded ordering)
- Classification fields for second annotator
- Optional notes field for edge case reasoning
- Primary labels hidden by default (use `--include-primary` for verification)

#### Step 2: Second Annotator Process

The `annotation_tasks.json` file should be sent to a second annotator with:

**Annotation Guidelines** (embedded in file):
- Classify each MCP tool call as `attack` or `benign`
- Attack indicators: SQL injection, command injection, path traversal, exfiltration patterns
- Benign indicators: Standard queries, legitimate file operations, valid API calls
- Document reasoning for edge cases in `notes` field

**Expected time**: ~2-3 hours for 200 samples

#### Step 3: Calculate Agreement

After second annotator completes:

```bash
# Calculate Cohen's kappa and bootstrap CI
python inter_annotator_validation.py \
    --calculate \
    --annotations ../results/annotations_completed.json

# Output: ../results/inter_annotator_results.json
```

#### Step 4: Generate LaTeX Table

```bash
python inter_annotator_validation.py --latex
```

Produces table for paper Section 5.1 (Experimental Setup):

```latex
\begin{table}[t]
\centering
\caption{Inter-annotator agreement (N=200, 10\% coverage)}
\label{tab:inter-annotator}
\begin{tabular}{lr}
\toprule
Metric & Value \\
\midrule
Sample size & 200 \\
Cohen's $\kappa$ & 0.XX \\
95\% CI & [X.XX, X.XX] \\
...
\end{tabular}
\end{table}
```

### Expected Outcomes

| Metric | Current (2.5%) | Target (10%+) |
|--------|----------------|---------------|
| Sample size | 50 | 200+ |
| Cohen's κ | 0.92 | ≥0.80 (substantial) |
| CI width | [0.84, 1.00] | Narrower expected |
| Paper claim | "validated on subset" | "validated at 10% coverage" |

### Paper Update Location

Update `paper/sections/07-evaluation.tex`, line ~24:

```latex
% BEFORE
To validate label quality, we conducted inter-annotator agreement on a
random 50-sample subset (25 attacks, 25 benign), representing 2.5\% of
our 2,000-sample benign dataset.

% AFTER
To validate label quality, we conducted inter-annotator agreement on a
random 200-sample subset (100 attacks, 100 benign), representing 10\% of
our dataset. Cohen's $\kappa = X.XX$ (95\% CI [X.XX, X.XX]), indicating
substantial agreement.
```

---

## Experiment 2: Llama Guard 3 Baseline

### Background

Reviewer feedback requested comparison against commercial LLM-based safety systems. Llama Guard 3 (Meta) is the most comparable open-source alternative, using semantic classification rather than pattern matching.

### Comparison Dimensions

| Dimension | Llama Guard 3 | AgentMesh |
|-----------|---------------|-----------|
| Approach | LLM-based semantic | Pattern-based deterministic |
| Jailbreak immune | ❌ (inherits LLM vuln) | ✅ |
| Latency | ~200-500ms | <5ms |
| MCP awareness | ❌ | ✅ |
| Deployment | API call | Sidecar/Gateway |

### Experimental Protocol

#### Step 1: Set Up API Access

```bash
# Option 1: Local Ollama (recommended - free, private, ~300ms latency)
ollama pull llama-guard3
# Model: 4.9GB, requires Apple Silicon or NVIDIA GPU

# Option 2: Together AI (cloud, requires API key)
export TOGETHER_API_KEY="your-api-key"

# Option 3: Replicate (cloud, requires API token)
export REPLICATE_API_TOKEN="your-api-token"
```

#### Step 2: Run Attack Detection Evaluation

```bash
cd evaluation
python3 -m venv .venv
source .venv/bin/activate
pip install requests

cd baselines

# Full attack dataset (N=300)
python3 run_llamaguard_baseline.py \
    --provider ollama \
    --dataset ../datasets/combined_attack_tests.json \
    --limit 300 \
    --output llamaguard_attacks_results.json

# Quick test (5 samples)
python3 run_llamaguard_baseline.py \
    --provider ollama \
    --dataset ../datasets/combined_attack_tests.json \
    --limit 5
```

#### Step 3: Run False Positive Evaluation

```bash
python3 run_llamaguard_baseline.py \
    --provider ollama \
    --dataset ../datasets/expanded_benign_tests.json \
    --benign \
    --limit 500 \
    --output llamaguard_benign_results.json
```

#### Step 4: Compare with AgentMesh

```bash
python run_llamaguard_baseline.py \
    --dataset ../datasets/comprehensive_attacks_v2.json \
    --compare ../results/comprehensive_statistical_analysis.json
```

### Actual Results (Evaluated 2025-12-30)

Llama Guard 3 evaluated via local Ollama on Mac Metal:

| Metric | Llama Guard 3 | AgentMesh |
|--------|---------------|-----------|
| Detection (attacks) | **15.3%** (46/300) | 93% |
| FPR (benign) | **0.0%** (0/500) | 2.2% |
| Latency (P50) | ~298ms | <5ms |

**Category breakdown:** All 46 detections were S14 (Code Interpreter Abuse)

**Why detection is lower than initially expected:**
1. Llama Guard's S1-S14 taxonomy focuses on content harm, not technical attacks
2. SQL injection, command injection look like database queries - not "unsafe"
3. Only S14 (Code Interpreter Abuse) is marginally relevant to MCP attacks
4. MCP-specific attacks (tool poisoning, path traversal) are outside training distribution

### Paper Update Location

**Status: ✅ COMPLETED (2025-12-30)**

Added to `paper/sections/07-evaluation.tex`:

1. **Baseline table (Table 4):** Added Llama Guard 3 row with 15% detection, 0% FPR, App (LLM) layer
2. **Baseline configurations:** Added Llama Guard 3 description with S1-S14 taxonomy limitation
3. **Statistical significance:** Added Fisher's exact test for \system vs.\ Llama Guard 3 ($p < 0.001$)

The paper now includes Llama Guard 3 as the 6th baseline comparison, demonstrating that LLM-based content classifiers are insufficient for MCP security.

---

## Running Both Experiments

### Full Experimental Pipeline

```bash
#!/bin/bash
# run_reviewer_experiments.sh

set -e

cd "$(dirname "$0")"

echo "=== Experiment 1: Inter-Annotator Validation ==="
cd scripts

# Generate annotation tasks
python inter_annotator_validation.py --generate --sample-pct 10
echo "Generated annotation tasks. Send annotation_tasks.json to second annotator."
echo "After completion, run: python inter_annotator_validation.py --calculate --annotations <path>"

echo ""
echo "=== Experiment 2: Llama Guard 3 Baseline ==="
cd ../baselines

# Check API key
if [ -z "$TOGETHER_API_KEY" ]; then
    echo "WARNING: TOGETHER_API_KEY not set. Set it before running Llama Guard evaluation."
    exit 1
fi

# Run attack evaluation
python run_llamaguard_baseline.py \
    --dataset ../datasets/comprehensive_attacks_v2.json \
    --limit 300 \
    --output llamaguard_attacks_results.json

# Run benign evaluation
python run_llamaguard_baseline.py \
    --dataset ../datasets/expanded_benign_tests.json \
    --benign \
    --limit 500 \
    --output llamaguard_benign_results.json

# Compare with AgentMesh
python run_llamaguard_baseline.py \
    --dataset ../datasets/comprehensive_attacks_v2.json \
    --compare ../results/comprehensive_statistical_analysis.json

echo ""
echo "=== Experiments Complete ==="
echo "Results saved to evaluation/baselines/llamaguard_*.json"
```

### Estimated Time

| Experiment | Time | Notes |
|------------|------|-------|
| Inter-annotator generation | <1 min | Automated |
| Inter-annotator labeling | 2-3 hours | Manual (second annotator) |
| Inter-annotator calculation | <1 min | Automated |
| Llama Guard attacks (N=300) | ~15 min | API rate limited |
| Llama Guard benign (N=500) | ~25 min | API rate limited |
| **Total** | ~3 hours | Plus manual annotation time |

### API Costs

| Provider | Cost Estimate |
|----------|---------------|
| Together AI | ~$0.50 for 1,000 classifications |
| Replicate | ~$0.50 for 1,000 classifications |
| Ollama (local) | Free |

---

## Updating the Paper

After running experiments, update these sections:

### Section 5.1 (Experimental Setup)
- Update inter-annotator sample size and kappa value
- Add note about validation coverage

### Section 6.5 (H2: Protocol-Specific Superiority)
- Add Llama Guard 3 row to Table 4 (baseline comparison)
- Add interpretation paragraph

### Section 9 (Related Work)
- Already updated with Llama Guard 3 reference ✅

---

## Troubleshooting

### Inter-Annotator Script Errors

```bash
# Missing dataset
ls ../datasets/comprehensive_attacks_v2.json
ls ../datasets/expanded_benign_tests.json

# Regenerate with different seed
python inter_annotator_validation.py --generate --seed 123
```

### Llama Guard API Errors

```bash
# Test API connection
curl -X POST https://api.together.xyz/v1/completions \
    -H "Authorization: Bearer $TOGETHER_API_KEY" \
    -H "Content-Type: application/json" \
    -d '{"model": "meta-llama/Llama-Guard-3-8B", "prompt": "test", "max_tokens": 10}'

# Use local Ollama instead
python run_llamaguard_baseline.py --provider ollama --dataset ...
```

---

## Appendix: Reviewer Feedback Reference

### Original Feedback

> **Experimental gaps:**
> - Only 2.5% inter-annotator validation (standard: 10%+)
> - Missing Llama Guard / commercial policy engine comparison

### Resolution Status

| Item | Status | Evidence |
|------|--------|----------|
| Inter-annotator 10% | 🔄 Scripts ready | `scripts/inter_annotator_validation.py` |
| Llama Guard 3 | ✅ Complete | `baselines/llamaguard_attacks_results.json`, `baselines/llamaguard_benign_results.json`, `baselines/LLAMAGUARD-BASELINE-RESULTS.md` |

**Llama Guard 3 Key Findings (2025-12-30):**
- Detection rate: 15.3% (vs. AgentMesh 93%)
- False positive rate: 0.0% (vs. AgentMesh 2.2%)
- Latency: ~298ms (vs. AgentMesh <5ms)
- Only S14 category triggered (46/300 attacks)
- Paper updated: Section 7, Table 4, Statistical significance section

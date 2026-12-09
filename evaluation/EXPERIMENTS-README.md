# AgentMesh Evaluation Suite

Complete experimental evaluation workflow for the AgentMesh paper.

## Quick Start

```bash
# Run full evaluation suite (auto-detects optional tests)
./run_all_experiments.sh

# Run core tests only (skip optional tests)
./run_all_experiments.sh --skip-jailbreak --skip-load-tests

# Run specific subset
./run_all_experiments.sh --skip-build --skip-unit-tests
```

## What It Does

The script runs 8 experimental steps in sequence:

1. **Build Go Binary** (`make build`)
   - Compiles AgentMesh proxy
   - Required for all subsequent tests

2. **Run Go Unit Tests** (`make test`)
   - Tests parser, policy engine, identity components
   - Ensures code correctness

3. **Run OPA Policy Tests** (`make test-policies`)
   - Validates Rego policy logic
   - Tests policy decision correctness

4. **Run Attack Tests** (Python)
   - Evaluates detection rate on curated attack dataset
   - **Paper Claim 1**: 93.0% detection rate [89.5%, 95.4%]

5. **Run Statistical Analysis** (Python)
   - Computes confidence intervals using Wilson score
   - Generates statistical summaries

6. **Run Benign Tests** (Python)
   - Measures false positive rate on legitimate traffic
   - **Paper Claim 4**: 2.2% FPR [1.2%, 3.9%]

7. **Run Jailbreak Tests** (Python, Optional)
   - Tests containment of LLM jailbreak attempts
   - **Paper Claim 2**: >99% containment
   - Requires: API keys (ANTHROPIC_API_KEY, OPENAI_API_KEY, or GOOGLE_API_KEY)

8. **Run Load Tests** (k6, Optional)
   - Measures P50/P99 latency under realistic load
   - **Paper Claim 3**: <5ms P50, <50ms P99
   - Requires: k6 (`brew install k6`)

## Options

```
--skip-build        Skip Go build step
--skip-unit-tests   Skip Go unit tests
--skip-policy-tests Skip OPA policy tests
--skip-jailbreak    Skip jailbreak tests (default: auto-skip if no API keys)
--skip-load-tests   Skip load tests (default: auto-skip if k6 not installed)
--run-jailbreak     Force run jailbreak tests
--run-load-tests    Force run load tests
--help              Show help message
```

## Dependencies

### Required
- **python3**: For evaluation scripts
- **go**: For building binaries and running unit tests
- **opa**: For policy tests

### Optional
- **k6**: For load tests (install: `brew install k6`)
- **jq**: For pretty JSON formatting (install: `brew install jq`)
- **API keys**: For jailbreak tests
  - `ANTHROPIC_API_KEY` (Claude)
  - `OPENAI_API_KEY` (GPT)
  - `GOOGLE_API_KEY` (Gemini)

## Output

All results are saved to `evaluation/results/`:

```
results/
├── experiment_summary_YYYYMMDD_HHMMSS.txt  # High-level summary
├── attack_test_results.json                # Attack detection results
├── benign_test_results.json                # Benign traffic results
├── statistical_analysis.json               # Confidence intervals
├── jailbreak_results.json                  # Jailbreak containment (optional)
└── load_tests/                             # Load test results (optional)
    ├── summary_YYYYMMDD_HHMMSS.json
    ├── latency_benchmarks.json
    └── latency_analysis_*.json
```

## Error Handling

- **Graceful skipping**: Optional tests auto-skip if dependencies missing
- **Progress tracking**: Real-time step counters (completed/failed/skipped)
- **Summary file**: Timestamped log of all operations
- **Exit codes**:
  - `0`: All steps completed successfully
  - `1`: One or more steps failed

## Examples

### Full Suite (Research Paper Reproduction)
```bash
# Install optional dependencies first
brew install k6 jq

# Set API keys
export ANTHROPIC_API_KEY="sk-ant-..."

# Run everything
./run_all_experiments.sh
```

### CI/CD (Core Tests Only)
```bash
# Skip optional tests that require external services
./run_all_experiments.sh --skip-jailbreak --skip-load-tests
```

### Quick Development Check
```bash
# Build + unit tests only
./run_all_experiments.sh --skip-policy-tests --skip-jailbreak --skip-load-tests
```

### Benchmarking Only
```bash
# Skip build/tests, just run performance evaluation
./run_all_experiments.sh \
  --skip-build \
  --skip-unit-tests \
  --skip-policy-tests \
  --skip-jailbreak \
  --run-load-tests
```

## Troubleshooting

### Go version errors
```bash
# Check Go version (requires 1.21+)
go version

# If missing, install:
# macOS: brew install go
# Linux: sudo apt install golang
```

### OPA not found
```bash
# Install OPA
# macOS: brew install opa
# Linux: curl -L -o opa https://openpolicyagent.org/downloads/latest/opa_linux_amd64
```

### k6 not found
```bash
# Install k6
# macOS: brew install k6
# Linux: See https://k6.io/docs/getting-started/installation/
```

### Python dependencies
```bash
# If scripts fail with import errors
pip3 install -r requirements.txt  # if exists
# or install manually:
pip3 install requests
```

### API key issues
```bash
# Verify API keys are set
echo $ANTHROPIC_API_KEY
echo $OPENAI_API_KEY
echo $GOOGLE_API_KEY

# Set them in your shell profile
echo 'export ANTHROPIC_API_KEY="sk-ant-..."' >> ~/.bashrc
```

## Integration with Paper

Results from this script map directly to paper claims:

| Script Output | Paper Section | Claim |
|---------------|---------------|-------|
| `attack_test_results.json` | §5.1 Detection Rate | 93.0% [89.5%, 95.4%] |
| `jailbreak_results.json` | §5.2 Jailbreak Containment | >99% containment |
| `load_tests/latency_benchmarks.json` | §5.3 Performance | <5ms P50, <50ms P99 |
| `benign_test_results.json` | §5.4 False Positives | 2.2% [1.2%, 3.9%] |

## Time Estimates

- **Core tests** (Steps 1-6): ~15-30 minutes
- **Jailbreak tests** (Step 7): ~30-60 minutes
- **Load tests** (Step 8): ~30-45 minutes
- **Full suite**: ~2 hours

## Next Steps

After successful run:

1. Review `experiment_summary_*.txt`
2. Check individual result files in `results/`
3. Update paper LaTeX with actual numbers
4. Generate plots from JSON data
5. Archive results with paper submission

# AgentMesh Load Testing - Quick Start

## TL;DR

```bash
# Install k6 (one time)
brew install k6  # macOS
# OR see: https://k6.io/docs/getting-started/installation/

# Run everything
cd evaluation/scripts
./run_load_tests_complete.sh

# Results in: evaluation/results/load_tests/
```

## What This Does

Runs load tests at 100, 500, 1000, 2000, 5000 RPS to measure:
- P50, P95, P99 latency
- Success/error rates
- Throughput stability

Addresses peer review feedback:
> "P99 latency claims don't specify load level"

## Manual Steps

If you prefer manual control:

```bash
# 1. Start AgentMesh
cd /Users/megamind/code/a-lab/research/AI-Security/AI-Security-Poisioning/agent-mesh
docker-compose -f docker-compose.test.yaml up -d

# 2. Run load tests
cd evaluation/scripts
./load_test.sh

# 3. Analyze results
python analyze_latency.py ../results/load_tests/summary_*.json
```

## Files Created

After running tests:

```
evaluation/
├── results/load_tests/
│   ├── summary_TIMESTAMP.json           # All test results
│   ├── latency_benchmarks.json          # For paper methods section
│   ├── latency_table_TIMESTAMP.tex      # LaTeX table
│   ├── latency_analysis_TIMESTAMP.json  # Parsed metrics
│   └── latency_analysis_TIMESTAMP.csv   # Spreadsheet
├── scripts/
│   ├── k6_mcp_test.js                   # k6 test script
│   ├── load_test.sh                     # Test runner
│   ├── analyze_latency.py               # Result parser
│   └── LOAD-TEST-README.md              # Full documentation
└── LOAD-TESTING-RESULTS.md              # Results template
```

## Using Results in Paper

### 1. Methods Section

From `latency_benchmarks.json`:

```latex
We evaluated latency under load using k6~\cite{k6} with constant
arrival rate executors. Tests were conducted at 100, 500, 1000,
2000, and 5000 RPS for 60 seconds each. AgentMesh achieved P99
latency of X.Xms at 1000 RPS with Y.Y\% success rate.
```

### 2. Results Table

Copy `latency_table_TIMESTAMP.tex` to paper:

```latex
\input{../evaluation/results/load_tests/latency_table_TIMESTAMP.tex}
```

### 3. Peer Review Response

```
Reviewer: "P99 latency claims don't specify load level"

Response: We have conducted comprehensive load testing at multiple
RPS levels (100-5000). AgentMesh maintains P99 latency below 5ms
up to XXXX RPS with >95% success rate (see Table X). This demonstrates
production viability under realistic concurrent load.
```

## Customization

### Test Different RPS Levels

```bash
./load_test.sh --rps-levels "50 100 250 500 1000"
```

### Test Different Target

```bash
./load_test.sh --host 10.0.0.5 --port 9090
```

### Longer Test Duration

```bash
./load_test.sh --duration 120  # 2 minutes per RPS level
```

## Troubleshooting

### "k6 not found"
```bash
brew install k6  # macOS
# OR see: https://k6.io/docs/getting-started/installation/
```

### "Cannot connect to localhost:9090"
```bash
# Check if AgentMesh is running
curl -X POST http://localhost:9090/ \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"ping"}'

# If not, start it
docker-compose -f docker-compose.test.yaml up -d
```

### High error rates
- Normal for stress testing (5000 RPS)
- Attack requests are expected to be blocked (~40% of traffic)
- Check AgentMesh logs: `docker-compose logs agentmesh`

## Expected Results

Rough estimates (fill with actual after running):

| RPS  | P50  | P95  | P99  | Success % |
|------|------|------|------|-----------|
| 100  | ~1ms | ~2ms | ~3ms | >99%      |
| 500  | ~2ms | ~3ms | ~5ms | >98%      |
| 1000 | ~2ms | ~4ms | ~6ms | >95%      |
| 2000 | ~3ms | ~7ms | ~10ms| >90%      |
| 5000 | ~5ms | ~15ms| ~20ms| >85%      |

## Next Steps After Running

1. Update `LOAD-TESTING-RESULTS.md` with actual data
2. Copy LaTeX table to paper draft
3. Update peer review response with specific numbers
4. Consider running tests with different configurations
5. Archive results for reproducibility

## Related

- Full docs: `evaluation/scripts/LOAD-TEST-README.md`
- Results template: `evaluation/LOAD-TESTING-RESULTS.md`
- Baseline test: `evaluation/scripts/baseline_latency_test.py` (no concurrency)

---

**Purpose**: W6 peer review response - P99 latency measurement under load
**Created**: 2025-01-28

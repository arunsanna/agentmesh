# AgentMesh Load Testing Infrastructure

## Overview

This directory contains load testing infrastructure to measure AgentMesh's P99 latency under realistic concurrent load, addressing peer review feedback about unspecified load levels in latency claims.

## Components

### 1. k6 Load Test Script (`k6_mcp_test.js`)

Modern JavaScript-based load testing using k6.

**Features**:
- Constant arrival rate executor (maintains target RPS)
- Configurable RPS levels
- Mix of benign and attack requests
- Automatic VU calculation
- Built-in metrics (P50, P95, P99, error rates)
- JSON result export

**Usage**:
```bash
k6 run --vus 10 --duration 60s \
  -e TARGET_HOST=localhost \
  -e TARGET_PORT=9090 \
  -e RPS_LEVEL=500 \
  k6_mcp_test.js
```

### 2. Load Test Runner (`load_test.sh`)

Bash script that orchestrates tests across multiple RPS levels.

**Features**:
- Runs tests at 100, 500, 1000, 2000, 5000 RPS
- Automatic cool-down between tests
- Connectivity checking
- Consolidated summary JSON
- Progress logging

**Usage**:
```bash
# Default (localhost:9090)
./load_test.sh

# Custom target
./load_test.sh --host 10.0.0.5 --port 9090

# Custom RPS levels
./load_test.sh --rps-levels "100 250 500 1000"

# Help
./load_test.sh --help
```

### 3. Analysis Script (`analyze_latency.py`)

Python script to parse k6 results and generate reports.

**Features**:
- Console table with key metrics
- Detailed analysis (compliance, degradation, throughput)
- Multiple output formats (JSON, CSV, LaTeX)
- Benchmark summary for paper

**Usage**:
```bash
python analyze_latency.py evaluation/results/load_tests/summary_TIMESTAMP.json
```

**Outputs**:
- `latency_analysis_TIMESTAMP.json` - Structured results
- `latency_analysis_TIMESTAMP.csv` - Spreadsheet-compatible
- `latency_table_TIMESTAMP.tex` - LaTeX table for paper
- `latency_benchmarks.json` - Summary for paper methods section

## Quick Start

### Prerequisites

1. **Install k6**:
   ```bash
   # macOS
   brew install k6

   # Ubuntu/Debian
   sudo gpg -k
   sudo gpg --no-default-keyring --keyring /usr/share/keyrings/k6-archive-keyring.gpg \
     --keyserver hkp://keyserver.ubuntu.com:80 \
     --recv-keys C5AD17C747E3415A3642D57D77C6C491D6AC1D69
   echo "deb [signed-by=/usr/share/keyrings/k6-archive-keyring.gpg] https://dl.k6.io/deb stable main" | \
     sudo tee /etc/apt/sources.list.d/k6.list
   sudo apt-get update
   sudo apt-get install k6

   # Other platforms
   # https://k6.io/docs/getting-started/installation/
   ```

2. **Start AgentMesh**:
   ```bash
   cd /Users/megamind/code/a-lab/research/AI-Security/AI-Security-Poisioning/agent-mesh

   # Option 1: Docker Compose
   docker-compose -f docker-compose.test.yaml up -d

   # Option 2: Local binary
   make build
   ./bin/agentmesh --config configs/default.yaml
   ```

### Running Tests

```bash
cd evaluation/scripts

# Run full load test suite
./load_test.sh

# Analyze results
python analyze_latency.py ../results/load_tests/summary_*.json
```

## Results

Test results are saved to `evaluation/results/load_tests/`:

```
load_tests/
├── summary_TIMESTAMP.json          # Consolidated summary
├── rps100_TIMESTAMP.json           # Raw k6 output per RPS level
├── rps100_TIMESTAMP.log            # Console logs
├── rps500_TIMESTAMP.json
├── rps500_TIMESTAMP.log
├── ...
├── latency_analysis_TIMESTAMP.json # Parsed results
├── latency_analysis_TIMESTAMP.csv  # Spreadsheet format
├── latency_table_TIMESTAMP.tex     # LaTeX table
└── latency_benchmarks.json         # Paper summary
```

## Interpreting Results

### Key Metrics

| Metric | Definition | Target |
|--------|------------|--------|
| P50 | 50th percentile latency | <2ms |
| P95 | 95th percentile latency | <5ms |
| P99 | 99th percentile latency | <5ms |
| Success Rate | % requests without errors | >95% |
| Error Rate | % failed requests | <5% |

### Expected Output

```
AgentMesh Load Test Results - Latency Analysis
================================================================================

RPS      P50 (ms)   P95 (ms)   P99 (ms)   Avg (ms)   Total Req    Success %   Error %
----------------------------------------------------------------------------------------------------
100      1.23       2.45       3.67       1.45       6000         99.8        0.2
500      1.56       3.12       4.89       1.78       30000        99.2        0.8
1000     2.01       4.23       5.12       2.34       60000        98.5        1.5
2000     3.45       7.89       11.2       4.12       120000       95.3        4.7
5000     5.67       15.3       23.4       6.89       300000       89.2        10.8
```

### Analysis Output

The analysis script provides:

1. **P99 Latency Targets**: Shows which RPS levels meet <5ms target
2. **Success Rate Analysis**: Identifies max stable RPS (>95% success)
3. **Latency Degradation**: Shows P99 increase from baseline to peak
4. **Throughput Analysis**: Compares actual vs. target RPS

## Customization

### Modifying Test Parameters

**k6_mcp_test.js**:
- `TEST_REQUESTS`: Add/modify test request patterns
- `options.scenarios`: Change test duration, executor type
- `options.thresholds`: Adjust pass/fail criteria

**load_test.sh**:
- `RPS_LEVELS`: Default RPS levels to test
- `DURATION`: Test duration per RPS level
- `TARGET_HOST/PORT`: Default target

**analyze_latency.py**:
- `generate_paper_table()`: Customize LaTeX output
- `print_detailed_analysis()`: Add custom analysis

### Adding New Request Types

Edit `k6_mcp_test.js`:

```javascript
const TEST_REQUESTS = [
  // ... existing requests ...
  {
    name: 'custom_tool',
    request: {
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'my_custom_tool',
        arguments: { /* ... */ },
      },
    },
    expected: 'allowed', // or 'blocked'
  },
];
```

## Troubleshooting

### k6 Not Found

```bash
# Verify installation
k6 version

# Reinstall if needed
brew reinstall k6  # macOS
```

### Connection Refused

```bash
# Check AgentMesh is running
curl -X POST http://localhost:9090/ \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"ping"}'

# Check port
netstat -an | grep 9090
```

### High Error Rates

Potential causes:
- AgentMesh overloaded (reduce RPS or increase resources)
- Policy denials (expected for attack requests)
- Network timeouts (increase test duration)
- Connection pool exhausted (check k6 maxVUs)

### Inconsistent Results

- Add warm-up period in k6 script
- Increase cool-down time between tests
- Run multiple iterations and average
- Check for background processes consuming resources

## Integration with Paper

### Using Results in Methods Section

From `latency_benchmarks.json`:

```latex
We measured latency under load using k6 with constant arrival rate
executors at 100, 500, 1000, 2000, and 5000 RPS. AgentMesh achieved
P99 latency of X.Xms at 1000 RPS with a Y.Y\% success rate.
```

### Using LaTeX Table

Copy `latency_table_TIMESTAMP.tex` directly into paper:

```latex
\input{evaluation/results/load_tests/latency_table_TIMESTAMP.tex}
```

### Addressing Peer Review

Original concern:
> "P99 latency claims don't specify load level"

Response:
> "We conducted load tests at 100-5000 RPS (see Table X). P99 latency
> remains below 5ms up to XXXX RPS, demonstrating production viability."

## Comparison to Baseline Test

The existing `baseline_latency_test.py` measures overhead without concurrency:
- 300 sequential requests
- No concurrent load
- Ideal for measuring raw overhead

The new k6 load tests measure production behavior:
- Sustained concurrent load
- Realistic request mix
- Stress testing

**Use both**:
1. Baseline test → Measure minimal overhead
2. Load test → Validate production readiness

## Future Enhancements

Potential improvements:
- [ ] Add distributed k6 for >10k RPS
- [ ] Implement CI/CD integration
- [ ] Add performance regression detection
- [ ] Create Grafana dashboards for real-time monitoring
- [ ] Add cloud provider load testing (AWS, GCP)

## References

- k6 Documentation: https://k6.io/docs/
- k6 Executors: https://k6.io/docs/using-k6/scenarios/executors/
- k6 Metrics: https://k6.io/docs/using-k6/metrics/

---

**Created**: 2025-01-28
**Author**: Arun Sanna
**Purpose**: W6 peer review response - P99 latency under load

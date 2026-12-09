# AgentMesh Load Testing Results

## Overview

This document contains load testing results for AgentMesh under varying concurrent request rates. The tests measure P50, P95, and P99 latency to address peer review feedback about latency claims under realistic production load.

## Methodology

### Test Configuration
- **Tool**: k6 (https://k6.io/)
- **Executor**: constant-arrival-rate (maintains target RPS throughout test)
- **Duration**: 60 seconds per RPS level
- **Cool-down**: 10 seconds between tests
- **Request Mix**:
  - 60% benign requests (allowed by policy)
  - 40% attack requests (blocked by policy)
  - Mix of read_file, list_directory, execute_command tools

### RPS Levels Tested
- 100 RPS (baseline)
- 500 RPS (moderate load)
- 1,000 RPS (production target)
- 2,000 RPS (high load)
- 5,000 RPS (stress test)

### Environment
- **AgentMesh Version**: [TBD - fill after test]
- **Deployment**: [TBD - Kubernetes/Docker/Local]
- **Hardware**: [TBD - CPU/Memory specs]
- **Policy Engine**: OPA with default security policies
- **Network**: [TBD - Same host/Network/Cross-AZ]

### Measurement Conditions

**Important**: A connection pool bug was fixed on 2025-11-29 that significantly impacted latency measurements:

- **Bug**: The `UpstreamPool.Get()` method performed a 1-byte read check to verify connection liveness before returning pooled connections (lines 240-260 in `cmd/agentmesh/main.go`)
- **Impact**: This check consumed the first byte of actual MCP responses, causing JSON parsing failures and inflating latency due to error handling
- **Fix**: Removed the byte-eating read check; pooled connections are now returned directly. Connection failures are detected naturally during actual read/write operations
- **Consequence**: All latency measurements in this document should be re-measured after this fix, as previous measurements include artificial latency from error recovery

**Status**: This bug has been fixed. Future load tests will reflect true latency without the connection pool overhead.

## Test Execution

### Prerequisites
1. AgentMesh proxy running and accessible
2. k6 installed (`brew install k6` on macOS)
3. Sufficient system resources (CPU/memory)

### Running Tests

```bash
# Basic usage (defaults to localhost:9090)
cd evaluation/scripts
./load_test.sh

# Custom target
./load_test.sh --host 10.0.0.5 --port 9090

# Custom RPS levels
./load_test.sh --rps-levels "50 100 250 500 1000"

# Custom duration
./load_test.sh --duration 120
```

### Analyzing Results

```bash
# Analyze latest results
python analyze_latency.py evaluation/results/load_tests/summary_TIMESTAMP.json

# Output includes:
# - Console table with key metrics
# - JSON file: latency_analysis_TIMESTAMP.json
# - CSV file: latency_analysis_TIMESTAMP.csv
# - LaTeX table: latency_table_TIMESTAMP.tex
# - Benchmark summary: latency_benchmarks.json
```

## Results

### Expected Results Format

| RPS | P50 (ms) | P95 (ms) | P99 (ms) | Avg (ms) | Total Req | Success % | Error % |
|-----|----------|----------|----------|----------|-----------|-----------|---------|
| 100 | [TBD]    | [TBD]    | [TBD]    | [TBD]    | [TBD]     | [TBD]     | [TBD]   |
| 500 | [TBD]    | [TBD]    | [TBD]    | [TBD]    | [TBD]     | [TBD]     | [TBD]   |
| 1000| [TBD]    | [TBD]    | [TBD]    | [TBD]    | [TBD]     | [TBD]     | [TBD]   |
| 2000| [TBD]    | [TBD]    | [TBD]    | [TBD]    | [TBD]     | [TBD]     | [TBD]   |
| 5000| [TBD]    | [TBD]    | [TBD]    | [TBD]    | [TBD]     | [TBD]     | [TBD]   |

### Actual Results

**Test Date**: [TBD]
**Environment**: [TBD]

<!-- Paste results from analyze_latency.py here after running tests -->

```
[Actual test output will be inserted here]
```

## Analysis

### P99 Latency Target Compliance

**Target**: P99 < 5ms at 1,000 RPS

- **Result**: [TBD - Met/Not Met]
- **Maximum RPS achieving <5ms P99**: [TBD]
- **P99 at 1,000 RPS**: [TBD]

### Success Rate Analysis

**Target**: >95% success rate

- **Result at 100 RPS**: [TBD]%
- **Result at 500 RPS**: [TBD]%
- **Result at 1,000 RPS**: [TBD]%
- **Result at 2,000 RPS**: [TBD]%
- **Result at 5,000 RPS**: [TBD]%

### Latency Degradation

- **P99 increase from 100 to 1,000 RPS**: [TBD]%
- **P99 increase from 100 to 5,000 RPS**: [TBD]%

### Bottleneck Identification

<!-- To be filled after test execution -->

Potential bottlenecks observed:
- [ ] OPA policy evaluation
- [ ] JSON-RPC parsing
- [ ] Network I/O
- [ ] Connection pooling
- [ ] Other: [specify]

## Key Findings

### Production Readiness

1. **Latency Claims**: [TBD - Based on results]
   - Original claim: "~5ms P99"
   - Updated claim: "[X]ms P99 at [Y] RPS"

2. **Throughput Capacity**: [TBD]
   - Maximum stable throughput: [X] RPS
   - Recommendation: Deploy with capacity for [Y] RPS peak load

3. **Error Rate**: [TBD]
   - Errors begin appearing at: [X] RPS
   - Root cause: [TBD]

### Comparison to Baseline

Baseline latency test (300 sequential requests, no concurrency):
- P99: [TBD from baseline_latency_test.py results]

Load test with concurrency:
- P99 at 100 RPS: [TBD]
- Difference: [TBD]

**Conclusion**: [TBD - Concurrency impact analysis]

## Recommendations

Based on load test results:

1. **Deployment Configuration**
   - Recommended RPS limit: [TBD]
   - Horizontal scaling threshold: [TBD]
   - Resource allocation: [TBD]

2. **Performance Optimization**
   - [ ] [TBD - Based on bottleneck analysis]
   - [ ] [TBD]

3. **Monitoring**
   - Alert on P99 > [X]ms
   - Alert on error rate > [Y]%
   - Scale out when RPS > [Z]

## Threats to Validity

### Internal Validity
- **Warm-up**: No warm-up period included; first requests may be slower
- **Cool-down**: 10s cool-down may not be sufficient for full system reset
- **Request Mix**: Synthetic requests may not represent real-world patterns

### External Validity
- **Test Environment**: [TBD - May differ from production]
- **Network Latency**: [TBD - Test network characteristics]
- **Backend Mock**: Using mock MCP server; real servers may have different latency

### Statistical Validity
- **Sample Size**: 60s per RPS level = 6,000 requests at 100 RPS, 300,000 at 5,000 RPS
- **Significance**: [TBD - Need statistical analysis of variance]

## Reproducibility

### Environment Setup

```bash
# 1. Build AgentMesh
cd /Users/megamind/code/a-lab/research/AI-Security/AI-Security-Poisioning/agent-mesh
make build

# 2. Start mock MCP server
docker-compose -f docker-compose.test.yaml up -d mock-mcp-server

# 3. Start AgentMesh proxy
./bin/agentmesh --config configs/default.yaml

# 4. Run load tests
cd evaluation/scripts
./load_test.sh
```

### Data Availability

Raw test data available at:
- K6 JSON output: `evaluation/results/load_tests/rps*_*.json`
- Test logs: `evaluation/results/load_tests/rps*_*.log`
- Summary: `evaluation/results/load_tests/summary_*.json`
- Analysis: `evaluation/results/load_tests/latency_benchmarks.json`

## References

1. k6 Documentation: https://k6.io/docs/
2. AgentMesh Architecture: [Link to architecture doc]
3. OPA Performance Benchmarks: https://www.openpolicyagent.org/docs/latest/performance/

## Appendix A: Sample k6 Output

```
[To be filled with actual k6 output after test execution]
```

## Appendix B: Statistical Analysis

<!-- To be filled if additional statistical analysis is performed -->

### Confidence Intervals

| RPS | P99 Mean | 95% CI Lower | 95% CI Upper | Std Dev |
|-----|----------|--------------|--------------|---------|
| 100 | [TBD]    | [TBD]        | [TBD]        | [TBD]   |
| 500 | [TBD]    | [TBD]        | [TBD]        | [TBD]   |
| ... | ...      | ...          | ...          | ...     |

---

**Document Version**: 1.0
**Last Updated**: [TBD]
**Author**: Arun Sanna
**Related Work**: arXiv:2511.19874 (Cross-LLM Backdoor Detection)

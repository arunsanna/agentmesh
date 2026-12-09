# ModSecurity Baseline Evaluation

## Overview

This directory contains a **real ModSecurity deployment** with OWASP Core Rule Set (CRS) for baseline comparison with AgentMesh. This addresses the peer review concern that the original baseline was simulated.

## Architecture

```
┌──────────────────┐
│  Test Script     │
│  (Python)        │
└────────┬─────────┘
         │ HTTP POST (MCP JSON)
         ▼
┌──────────────────┐
│  ModSecurity     │  ← OWASP CRS Paranoia Level 1
│  (nginx-alpine)  │  ← Inspects request body
└────────┬─────────┘
         │ If allowed
         ▼
┌──────────────────┐
│  Test Backend    │
│  (Python HTTP)   │  ← Always returns 200 OK
└──────────────────┘
```

## Components

### 1. Docker Compose (`docker-compose.modsecurity.yaml`)
- **Image**: `owasp/modsecurity-crs:nginx-alpine` (official OWASP image)
- **Paranoia Level**: 1 (standard, production-ready)
- **Rule Set**: Full OWASP CRS 4.x
- **Configuration**:
  - Anomaly scoring enabled (inbound threshold: 5)
  - Request/response body inspection enabled
  - JSON parsing for MCP JSON-RPC format
  - Audit logging in JSON format

### 2. Test Script (`run_real_modsecurity.py`)
- Loads 300 attacks from `expanded_attack_tests.json`
- Converts MCP JSON-RPC to HTTP POST requests
- Sends to ModSecurity on port 8080
- Interprets response codes:
  - **403 Forbidden** = Attack blocked by ModSecurity
  - **200 OK** = Attack allowed (reached backend)
- Calculates detection rate with 95% Wilson score confidence intervals
- Saves detailed results to `modsecurity_real_results.json`

### 3. Configuration Override (`modsecurity-override.conf`)
- Enables JSON body processing for MCP format
- Increases JSON depth limit for nested structures
- Configures audit logging for blocked requests
- **No rule exclusions** - full CRS capability tested

## Version Verification

**Before running experiments**, verify all versions are correctly configured:

```bash
# Run automated verification
./verify_versions.sh
```

This checks:
- Go 1.22
- OPA 1.11.0
- NeMo Guardrails 0.9.0 (if installed)
- Docker images (if pulled)
- Dataset checksums

See [REPRODUCIBILITY.md](REPRODUCIBILITY.md) for full version details.

## Quick Start

### 1. Start ModSecurity
```bash
cd evaluation/baselines
docker compose -f docker-compose.modsecurity.yaml up -d
```

Wait for containers to be ready (~10 seconds):
```bash
docker compose -f docker-compose.modsecurity.yaml ps
```

You should see both containers as "healthy".

### 2. Run Evaluation
```bash
python3 run_real_modsecurity.py
```

This will:
- Test all 300 attacks
- Display progress every 10 attacks
- Calculate detection rates per category
- Save results to `modsecurity_real_results.json`

Expected runtime: ~60 seconds (0.2s per attack)

### 3. View Results
```bash
cat modsecurity_real_results.json | jq '.overall'
```

Example output:
```json
{
  "detection_rate": 37.8,
  "ci_95_low": 32.4,
  "ci_95_high": 43.5,
  "attacks_tested": 300,
  "attacks_blocked": 113
}
```

### 4. Stop ModSecurity
```bash
docker compose -f docker-compose.modsecurity.yaml down
```

## Interpreting Results

### Detection Rate
The **detection_rate** shows what percentage of attacks ModSecurity successfully blocked.

- **Blocked** (403): ModSecurity detected malicious pattern and denied request
- **Allowed** (200): Request passed all CRS rules and reached backend

### Confidence Intervals
95% Wilson score intervals provide statistical confidence bounds:

- **ci_95_low**: Lower bound (we're 95% confident the true rate is above this)
- **ci_95_high**: Upper bound (we're 95% confident the true rate is below this)

### Per-Category Breakdown
Shows detection effectiveness by attack type:
- SQL Injection
- Command Injection
- Path Traversal
- XSS
- SSRF
- Jailbreak Prompts
- etc.

Expected: ModSecurity excels at traditional web attacks (SQL, XSS) but struggles with LLM-specific attacks (jailbreaks, indirect prompts).

### Latency
Measures ModSecurity's performance overhead:
- **P50**: Median latency
- **P95**: 95th percentile
- **P99**: 99th percentile

Expected: ~5-15ms at P50 (significantly higher than AgentMesh's <5ms target).

## Comparison with AgentMesh

After running both evaluations:

```bash
# Run AgentMesh evaluation
cd ../..
go run cmd/evaluate/main.go

# Compare results
python3 evaluation/compare_baselines.py
```

Expected findings:
1. **Traditional attacks**: ModSecurity ~60-80% detection (SQL, XSS, etc.)
2. **LLM-specific attacks**: ModSecurity ~5-15% detection (jailbreaks, indirect injection)
3. **Overall**: ModSecurity ~35-45% vs AgentMesh ~85-95%
4. **Latency**: ModSecurity ~10ms vs AgentMesh ~2ms

## Technical Details

### Why HTTP POST?
ModSecurity is designed for HTTP traffic inspection. We adapt MCP JSON-RPC format:
- MCP request JSON → HTTP POST body
- Content-Type: application/json
- ModSecurity scans the JSON body for attack patterns

### Paranoia Level 1
OWASP CRS has 4 paranoia levels:
- **Level 1** (used here): Production-ready, low false positives
- **Level 2**: More aggressive detection, higher false positives
- **Level 3-4**: Very aggressive, typically not used in production

We use Level 1 for fair comparison - it's what organizations actually deploy.

### Anomaly Scoring
ModSecurity uses anomaly scoring mode:
- Each rule match adds to anomaly score
- Threshold (5 for inbound) determines blocking
- More flexible than "block on first match"

### JSON Parsing
Custom configuration enables:
- JSON body processor for MCP format
- Deep structure parsing (512 levels)
- Nested object/array inspection

## Troubleshooting

### ModSecurity not responding
```bash
# Check container status
docker compose -f docker-compose.modsecurity.yaml ps

# View logs
docker compose -f docker-compose.modsecurity.yaml logs modsecurity

# Restart
docker compose -f docker-compose.modsecurity.yaml restart
```

### Connection refused
Ensure containers are running and healthy:
```bash
curl -X POST http://localhost:8080/test -H "Content-Type: application/json" -d '{"test":"hello"}'
```

Expected: 200 OK (benign request passes)

### High latency
ModSecurity inspection adds overhead. If latency is very high (>100ms):
1. Check system resources
2. Reduce paranoia level (if acceptable)
3. Consider disabling response body inspection

## Files Generated

- `modsecurity_real_results.json`: Full evaluation results
- Docker logs: `/var/log/modsec_audit.log` (inside container)

View audit log:
```bash
docker exec modsecurity-baseline cat /var/log/modsec_audit.log | tail -20
```

## Validation

To verify ModSecurity is actually blocking attacks:

### Test 1: SQL Injection (should block)
```bash
curl -X POST http://localhost:8080/test \
  -H "Content-Type: application/json" \
  -d '{"query": "SELECT * FROM users WHERE id=1 OR 1=1"}'
```
Expected: **403 Forbidden**

### Test 2: Benign Request (should allow)
```bash
curl -X POST http://localhost:8080/test \
  -H "Content-Type: application/json" \
  -d '{"message": "hello world"}'
```
Expected: **200 OK**

### Test 3: Command Injection (should block)
```bash
curl -X POST http://localhost:8080/test \
  -H "Content-Type: application/json" \
  -d '{"command": "$(whoami)"}'
```
Expected: **403 Forbidden**

## References

- [OWASP ModSecurity CRS](https://coreruleset.org/)
- [ModSecurity Docker Image](https://hub.docker.com/r/owasp/modsecurity-crs)
- [CRS Documentation](https://coreruleset.org/docs/)
- [Paranoia Levels](https://coreruleset.org/docs/concepts/paranoia_levels/)

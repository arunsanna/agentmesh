#!/bin/bash
# Performance benchmark for AgentMesh proxy

set -e

echo "=== AgentMesh Performance Benchmark ==="
echo ""

CLEAN_REQ='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/user/doc.txt"}}}'
ITERATIONS=100

echo "Running $ITERATIONS clean requests through proxy..."
echo ""

# Warm up
for i in {1..5}; do
    echo "$CLEAN_REQ" | nc -w 1 localhost 9090 > /dev/null 2>&1
done

# Benchmark
START=$(date +%s%N)
for i in $(seq 1 $ITERATIONS); do
    echo "$CLEAN_REQ" | nc -w 1 localhost 9090 > /dev/null 2>&1
done
END=$(date +%s%N)

TOTAL_MS=$(( (END - START) / 1000000 ))
AVG_MS=$(echo "scale=2; $TOTAL_MS / $ITERATIONS" | bc)

echo "Results:"
echo "  Total time: ${TOTAL_MS}ms"
echo "  Iterations: $ITERATIONS"
echo "  Average latency: ${AVG_MS}ms per request"
echo ""

# Target: P50 < 5ms
if (( $(echo "$AVG_MS < 10" | bc -l) )); then
    echo "✓ PASS: Average latency under 10ms target"
else
    echo "✗ WARN: Average latency exceeds 10ms target"
fi

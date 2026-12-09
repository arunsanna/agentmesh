#!/bin/bash
#
# Complete Load Testing Workflow for AgentMesh
#
# This script runs the full load testing workflow:
# 1. Verify prerequisites
# 2. Start AgentMesh (if not running)
# 3. Run load tests
# 4. Analyze results
# 5. Generate reports
#
# Usage:
#   ./run_load_tests_complete.sh [--skip-setup]
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

SKIP_SETUP=false

# Parse arguments
while [[ $# -gt 0 ]]; do
  case $1 in
    --skip-setup)
      SKIP_SETUP=true
      shift
      ;;
    *)
      echo -e "${RED}Unknown option: $1${NC}"
      exit 1
      ;;
  esac
done

echo -e "${BLUE}======================================================================${NC}"
echo -e "${BLUE}AgentMesh Complete Load Testing Workflow${NC}"
echo -e "${BLUE}======================================================================${NC}"
echo ""

# Step 1: Check prerequisites
echo -e "${YELLOW}Step 1/5: Checking prerequisites...${NC}"

# Check k6
if ! command -v k6 &> /dev/null; then
  echo -e "${RED}Error: k6 not installed${NC}"
  echo "Install: brew install k6 (macOS) or see https://k6.io/docs/getting-started/installation/"
  exit 1
fi
echo -e "${GREEN}✓ k6 found: $(k6 version | head -n1)${NC}"

# Check Python
if ! command -v python3 &> /dev/null; then
  echo -e "${RED}Error: python3 not found${NC}"
  exit 1
fi
echo -e "${GREEN}✓ Python found: $(python3 --version)${NC}"

# Check jq (optional but recommended)
if ! command -v jq &> /dev/null; then
  echo -e "${YELLOW}Warning: jq not installed (summary formatting will be basic)${NC}"
  echo "Install: brew install jq (macOS)"
else
  echo -e "${GREEN}✓ jq found${NC}"
fi

echo ""

# Step 2: Setup AgentMesh (if needed)
if ! $SKIP_SETUP; then
  echo -e "${YELLOW}Step 2/5: Setting up AgentMesh...${NC}"

  # Check if AgentMesh is running
  if curl -s -X POST http://localhost:9090/ \
       -H "Content-Type: application/json" \
       -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' \
       --max-time 2 &> /dev/null; then
    echo -e "${GREEN}✓ AgentMesh already running on port 9090${NC}"
  else
    echo -e "${YELLOW}AgentMesh not detected on port 9090${NC}"
    echo "Starting AgentMesh via Docker Compose..."

    cd "${PROJECT_ROOT}"
    if [ -f "docker-compose.test.yaml" ]; then
      docker-compose -f docker-compose.test.yaml up -d
      echo "Waiting for AgentMesh to start..."
      sleep 5

      if curl -s -X POST http://localhost:9090/ \
           -H "Content-Type: application/json" \
           -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' \
           --max-time 2 &> /dev/null; then
        echo -e "${GREEN}✓ AgentMesh started successfully${NC}"
      else
        echo -e "${RED}Error: AgentMesh failed to start${NC}"
        echo "Check logs: docker-compose -f docker-compose.test.yaml logs"
        exit 1
      fi
    else
      echo -e "${RED}Error: docker-compose.test.yaml not found${NC}"
      echo "Please start AgentMesh manually and re-run with --skip-setup"
      exit 1
    fi
  fi
else
  echo -e "${YELLOW}Step 2/5: Skipping setup (--skip-setup specified)${NC}"
fi

echo ""

# Step 3: Run load tests
echo -e "${YELLOW}Step 3/5: Running load tests...${NC}"
cd "${SCRIPT_DIR}"

if ! ./load_test.sh --skip-install; then
  echo -e "${RED}Error: Load tests failed${NC}"
  exit 1
fi

echo ""

# Step 4: Analyze results
echo -e "${YELLOW}Step 4/5: Analyzing results...${NC}"

# Find latest summary file
LATEST_SUMMARY=$(ls -t "${PROJECT_ROOT}/evaluation/results/load_tests/summary_"*.json 2>/dev/null | head -n1)

if [ -z "$LATEST_SUMMARY" ]; then
  echo -e "${RED}Error: No summary file found${NC}"
  exit 1
fi

echo "Found summary: ${LATEST_SUMMARY}"

if ! python3 analyze_latency.py "${LATEST_SUMMARY}"; then
  echo -e "${RED}Error: Analysis failed${NC}"
  exit 1
fi

echo ""

# Step 5: Generate report summary
echo -e "${YELLOW}Step 5/5: Generating report summary...${NC}"

BENCHMARKS_FILE="${PROJECT_ROOT}/evaluation/results/load_tests/latency_benchmarks.json"

if [ -f "$BENCHMARKS_FILE" ]; then
  echo -e "${GREEN}✓ Benchmark summary created: ${BENCHMARKS_FILE}${NC}"

  if command -v jq &> /dev/null; then
    echo ""
    echo "Key Findings:"
    jq -r '.key_findings | to_entries | .[] | "  \(.key): \(.value)"' "$BENCHMARKS_FILE"
  fi
else
  echo -e "${RED}Warning: Benchmark summary not found${NC}"
fi

echo ""
echo -e "${BLUE}======================================================================${NC}"
echo -e "${GREEN}Load Testing Workflow Complete${NC}"
echo -e "${BLUE}======================================================================${NC}"
echo ""
echo "Next steps:"
echo "  1. Review results in: evaluation/results/load_tests/"
echo "  2. Update LOAD-TESTING-RESULTS.md with actual data"
echo "  3. Copy LaTeX table to paper"
echo "  4. Address peer review with specific numbers"
echo ""
echo "Files created:"
echo "  - Summary:      ${LATEST_SUMMARY}"
echo "  - Benchmarks:   ${BENCHMARKS_FILE}"
echo "  - Analysis:     evaluation/results/load_tests/latency_analysis_*.json"
echo "  - LaTeX table:  evaluation/results/load_tests/latency_table_*.tex"
echo ""

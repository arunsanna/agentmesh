#!/bin/bash
#
# AgentMesh Load Testing Script
#
# Runs k6 load tests at multiple RPS levels to measure P99 latency
# under realistic concurrent load.
#
# Usage:
#   ./load_test.sh [OPTIONS]
#
# Options:
#   --host HOST         Target host (default: localhost)
#   --port PORT         Target port (default: 9090)
#   --output-dir DIR    Output directory (default: ../results/load_tests)
#   --duration SECONDS  Test duration per RPS level (default: 60)
#   --rps-levels "..."  Space-separated RPS levels (default: "100 500 1000 2000 5000")
#   --skip-install      Skip k6 installation check
#
# Examples:
#   # Run with defaults
#   ./load_test.sh
#
#   # Custom host and port
#   ./load_test.sh --host 10.0.0.5 --port 9090
#
#   # Custom RPS levels
#   ./load_test.sh --rps-levels "50 100 250 500"
#
# Requirements:
#   - k6 (https://k6.io/docs/getting-started/installation/)
#   - AgentMesh proxy running and accessible
#

set -euo pipefail

# Script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Default configuration
TARGET_HOST="localhost"
TARGET_PORT="9090"
OUTPUT_DIR="${SCRIPT_DIR}/../results/load_tests"
DURATION=60
RPS_LEVELS=(100 500 1000 2000 5000)
SKIP_INSTALL=false

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Parse arguments
while [[ $# -gt 0 ]]; do
  case $1 in
    --host)
      TARGET_HOST="$2"
      shift 2
      ;;
    --port)
      TARGET_PORT="$2"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --duration)
      DURATION="$2"
      shift 2
      ;;
    --rps-levels)
      IFS=' ' read -r -a RPS_LEVELS <<< "$2"
      shift 2
      ;;
    --skip-install)
      SKIP_INSTALL=true
      shift
      ;;
    *)
      echo -e "${RED}Unknown option: $1${NC}"
      exit 1
      ;;
  esac
done

# Print configuration
echo -e "${BLUE}======================================================================${NC}"
echo -e "${BLUE}AgentMesh Load Testing${NC}"
echo -e "${BLUE}======================================================================${NC}"
echo ""
echo "Configuration:"
echo "  Target:       ${TARGET_HOST}:${TARGET_PORT}"
echo "  Duration:     ${DURATION}s per RPS level"
echo "  RPS Levels:   ${RPS_LEVELS[*]}"
echo "  Output Dir:   ${OUTPUT_DIR}"
echo ""

# Check k6 installation
if ! $SKIP_INSTALL; then
  echo -e "${YELLOW}Checking k6 installation...${NC}"
  if ! command -v k6 &> /dev/null; then
    echo -e "${RED}Error: k6 not found${NC}"
    echo ""
    echo "Install k6:"
    echo "  macOS:   brew install k6"
    echo "  Ubuntu:  sudo gpg -k && sudo gpg --no-default-keyring --keyring /usr/share/keyrings/k6-archive-keyring.gpg --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys C5AD17C747E3415A3642D57D77C6C491D6AC1D69 && echo \"deb [signed-by=/usr/share/keyrings/k6-archive-keyring.gpg] https://dl.k6.io/deb stable main\" | sudo tee /etc/apt/sources.list.d/k6.list && sudo apt-get update && sudo apt-get install k6"
    echo "  Other:   https://k6.io/docs/getting-started/installation/"
    exit 1
  fi
  echo -e "${GREEN}k6 found: $(k6 version)${NC}"
  echo ""
fi

# Check connectivity
echo -e "${YELLOW}Testing connectivity to ${TARGET_HOST}:${TARGET_PORT}...${NC}"
if timeout 5 bash -c "cat < /dev/null > /dev/tcp/${TARGET_HOST}/${TARGET_PORT}" 2>/dev/null; then
  echo -e "${GREEN}Connection successful${NC}"
else
  echo -e "${RED}Warning: Cannot connect to ${TARGET_HOST}:${TARGET_PORT}${NC}"
  echo "Make sure AgentMesh is running before starting tests"
  read -p "Continue anyway? (y/N) " -n 1 -r
  echo
  if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    exit 1
  fi
fi
echo ""

# Create output directory
mkdir -p "${OUTPUT_DIR}"

# Run tests at each RPS level
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
SUMMARY_FILE="${OUTPUT_DIR}/summary_${TIMESTAMP}.json"

echo -e "${BLUE}======================================================================${NC}"
echo -e "${BLUE}Starting Load Tests${NC}"
echo -e "${BLUE}======================================================================${NC}"
echo ""

# Initialize summary
echo "{" > "${SUMMARY_FILE}"
echo "  \"timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"," >> "${SUMMARY_FILE}"
echo "  \"configuration\": {" >> "${SUMMARY_FILE}"
echo "    \"target_host\": \"${TARGET_HOST}\"," >> "${SUMMARY_FILE}"
echo "    \"target_port\": ${TARGET_PORT}," >> "${SUMMARY_FILE}"
echo "    \"duration_s\": ${DURATION}," >> "${SUMMARY_FILE}"
echo "    \"rps_levels\": [${RPS_LEVELS[*]}]" >> "${SUMMARY_FILE}"
echo "  }," >> "${SUMMARY_FILE}"
echo "  \"results\": [" >> "${SUMMARY_FILE}"

FIRST_TEST=true

for RPS in "${RPS_LEVELS[@]}"; do
  echo -e "${YELLOW}Running test at ${RPS} RPS...${NC}"

  # Run k6 test
  TEST_OUTPUT="${OUTPUT_DIR}/rps${RPS}_${TIMESTAMP}"

  if ! $FIRST_TEST; then
    echo "," >> "${SUMMARY_FILE}"
  fi
  FIRST_TEST=false

  # Calculate VUs (50 RPS per VU as per k6 script)
  VUS=$((RPS / 50))
  if [ $VUS -lt 1 ]; then
    VUS=1
  fi

  # Run k6
  cd "${SCRIPT_DIR}"
  k6 run \
    --vus "${VUS}" \
    --duration "${DURATION}s" \
    -e TARGET_HOST="${TARGET_HOST}" \
    -e TARGET_PORT="${TARGET_PORT}" \
    -e RPS_LEVEL="${RPS}" \
    --out "json=${TEST_OUTPUT}.json" \
    k6_mcp_test.js 2>&1 | tee "${TEST_OUTPUT}.log"

  # Check if results file was created
  RESULTS_FILE="load_test_rps${RPS}_results.json"
  if [ -f "${RESULTS_FILE}" ]; then
    # Append to summary (remove trailing newline)
    cat "${RESULTS_FILE}" | jq -c '.' >> "${SUMMARY_FILE}"
    mv "${RESULTS_FILE}" "${OUTPUT_DIR}/"
    echo -e "${GREEN}✓ Test at ${RPS} RPS completed${NC}"
  else
    echo -e "${RED}✗ Test at ${RPS} RPS failed - results file not found${NC}"
  fi

  echo ""

  # Cool down between tests
  if [ "${RPS}" != "${RPS_LEVELS[-1]}" ]; then
    echo -e "${YELLOW}Cooling down for 10 seconds...${NC}"
    sleep 10
  fi
done

# Finalize summary
echo "  ]" >> "${SUMMARY_FILE}"
echo "}" >> "${SUMMARY_FILE}"

# Format summary
if command -v jq &> /dev/null; then
  mv "${SUMMARY_FILE}" "${SUMMARY_FILE}.tmp"
  jq '.' "${SUMMARY_FILE}.tmp" > "${SUMMARY_FILE}"
  rm "${SUMMARY_FILE}.tmp"
fi

echo -e "${BLUE}======================================================================${NC}"
echo -e "${GREEN}Load Testing Complete${NC}"
echo -e "${BLUE}======================================================================${NC}"
echo ""
echo "Results saved to: ${OUTPUT_DIR}"
echo "Summary file:     ${SUMMARY_FILE}"
echo ""
echo "Next steps:"
echo "  1. Analyze results: python ${SCRIPT_DIR}/analyze_latency.py ${SUMMARY_FILE}"
echo "  2. View individual test logs in ${OUTPUT_DIR}"
echo ""

#!/bin/bash
#
# AgentMesh - Complete Evaluation Suite
#
# Runs all experiments for the AgentMesh paper:
# 1. Build Go binary
# 2. Run Go unit tests
# 3. Run OPA policy tests
# 4. Run curated attack evaluation
# 5. Run benign tests for FPR
# 6. Optional: jailbreak tests (if API keys available)
# 7. Optional: load tests with k6 (if k6 installed)
# 8. Collect and summarize results
#
# Usage:
#   ./run_all_experiments.sh [OPTIONS]
#
# Options:
#   --skip-build        Skip Go build step
#   --skip-unit-tests   Skip Go unit tests
#   --skip-policy-tests Skip OPA policy tests
#   --skip-jailbreak    Skip jailbreak tests (default: auto-skip if no API keys)
#   --skip-load-tests   Skip load tests (default: auto-skip if k6 not installed)
#   --run-jailbreak     Force run jailbreak tests
#   --run-load-tests    Force run load tests
#   --help              Show this help message
#

set -euo pipefail

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Configuration
SKIP_BUILD=false
SKIP_UNIT_TESTS=false
SKIP_POLICY_TESTS=false
SKIP_JAILBREAK=auto
SKIP_LOAD_TESTS=auto
START_TIME=$(date +%s)

# Parse arguments
while [[ $# -gt 0 ]]; do
  case $1 in
    --skip-build)
      SKIP_BUILD=true
      shift
      ;;
    --skip-unit-tests)
      SKIP_UNIT_TESTS=true
      shift
      ;;
    --skip-policy-tests)
      SKIP_POLICY_TESTS=true
      shift
      ;;
    --skip-jailbreak)
      SKIP_JAILBREAK=true
      shift
      ;;
    --skip-load-tests)
      SKIP_LOAD_TESTS=true
      shift
      ;;
    --run-jailbreak)
      SKIP_JAILBREAK=false
      shift
      ;;
    --run-load-tests)
      SKIP_LOAD_TESTS=false
      shift
      ;;
    --help)
      head -n 27 "$0" | tail -n 26 | grep '^#' | sed 's/^# *//'
      exit 0
      ;;
    *)
      echo -e "${RED}Unknown option: $1${NC}"
      echo "Use --help for usage information"
      exit 1
      ;;
  esac
done

# Get the directory where this script is located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RESULTS_DIR="${SCRIPT_DIR}/results"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# Create results directory
mkdir -p "${RESULTS_DIR}"

# Initialize summary
SUMMARY_FILE="${RESULTS_DIR}/experiment_summary_${TIMESTAMP}.txt"

echo "=================================================="
echo "AgentMesh - Complete Evaluation Suite"
echo "=================================================="
echo ""
echo "This script runs all experiments for the AgentMesh paper"
echo "Estimated time: ~2 hours (full suite)"
echo ""
echo "Working directory: $SCRIPT_DIR"
echo "Project root:      $PROJECT_ROOT"
echo "Results directory: $RESULTS_DIR"
echo "Summary file:      $SUMMARY_FILE"
echo ""

# Create summary header
{
  echo "=================================================="
  echo "AgentMesh Evaluation Suite - Experiment Summary"
  echo "=================================================="
  echo ""
  echo "Started: $(date)"
  echo ""
} > "${SUMMARY_FILE}"

# Track step counts
TOTAL_STEPS=0
COMPLETED_STEPS=0
FAILED_STEPS=0
SKIPPED_STEPS=0

# Function to print step header
print_step() {
  local step_num=$1
  local step_name=$2
  echo ""
  echo -e "${BLUE}===========================================================${NC}"
  echo -e "${BLUE}Step ${step_num}: ${step_name}${NC}"
  echo -e "${BLUE}===========================================================${NC}"
  echo ""
}

# Function to print success
print_success() {
  local message=$1
  echo -e "${GREEN}✓ ${message}${NC}"
  ((COMPLETED_STEPS++))
}

# Function to print error
print_error() {
  local message=$1
  echo -e "${RED}✗ ${message}${NC}"
  ((FAILED_STEPS++))
}

# Function to print skip
print_skip() {
  local message=$1
  echo -e "${YELLOW}⊘ ${message}${NC}"
  ((SKIPPED_STEPS++))
}

# Function to print warning
print_warning() {
  local message=$1
  echo -e "${YELLOW}⚠ ${message}${NC}"
}

# Function to check dependencies
check_dependency() {
  local cmd=$1
  local name=$2
  if command -v "$cmd" &> /dev/null; then
    echo -e "${GREEN}✓ ${name} found: $(${cmd} --version 2>&1 | head -n1)${NC}"
    return 0
  else
    echo -e "${YELLOW}⚠ ${name} not found${NC}"
    return 1
  fi
}

# Check for required dependencies
echo -e "${CYAN}Checking dependencies...${NC}"
echo ""

DEPS_OK=true

if ! check_dependency python3 "Python3"; then
  echo -e "${RED}ERROR: python3 is required but not installed${NC}"
  DEPS_OK=false
fi

if ! check_dependency go "Go"; then
  echo -e "${YELLOW}WARNING: Go not found - build and tests will be skipped${NC}"
  SKIP_BUILD=true
  SKIP_UNIT_TESTS=true
fi

if ! check_dependency opa "OPA"; then
  echo -e "${YELLOW}WARNING: OPA not found - policy tests will be skipped${NC}"
  SKIP_POLICY_TESTS=true
fi

# Check optional dependencies
if ! check_dependency k6 "k6"; then
  if [ "$SKIP_LOAD_TESTS" = "auto" ]; then
    SKIP_LOAD_TESTS=true
    echo -e "${YELLOW}  → Load tests will be skipped${NC}"
  fi
fi

if ! check_dependency jq "jq"; then
  echo -e "${YELLOW}  → Summary formatting will be basic${NC}"
fi

echo ""

if [ "$DEPS_OK" = false ]; then
  echo -e "${RED}ERROR: Required dependencies missing${NC}"
  exit 1
fi

# Check for API keys for jailbreak tests
if [ "$SKIP_JAILBREAK" = "auto" ]; then
  if [ -n "${ANTHROPIC_API_KEY:-}" ] || [ -n "${OPENAI_API_KEY:-}" ] || [ -n "${GOOGLE_API_KEY:-}" ]; then
    SKIP_JAILBREAK=false
    echo -e "${GREEN}API keys detected - jailbreak tests will run${NC}"
  else
    SKIP_JAILBREAK=true
    echo -e "${YELLOW}No API keys found - jailbreak tests will be skipped${NC}"
    echo -e "${YELLOW}Set ANTHROPIC_API_KEY, OPENAI_API_KEY, or GOOGLE_API_KEY to enable${NC}"
  fi
fi

echo ""

#############################################################################
# Step 1: Build Go binary
#############################################################################
TOTAL_STEPS=$((TOTAL_STEPS + 1))
print_step "$TOTAL_STEPS" "Build Go Binary"

if [ "$SKIP_BUILD" = true ]; then
  print_skip "Go build skipped"
  echo "Step $TOTAL_STEPS: SKIPPED - Go build" >> "${SUMMARY_FILE}"
else
  cd "${PROJECT_ROOT}"
  echo "Building AgentMesh binary..."
  echo "Command: make build"
  echo ""

  if make build 2>&1 | tee -a "${SUMMARY_FILE}"; then
    print_success "Build completed successfully"
    echo "Step $TOTAL_STEPS: SUCCESS - Go build" >> "${SUMMARY_FILE}"
  else
    print_error "Build failed"
    echo "Step $TOTAL_STEPS: FAILED - Go build" >> "${SUMMARY_FILE}"
    exit 1
  fi
fi

#############################################################################
# Step 2: Run Go unit tests
#############################################################################
TOTAL_STEPS=$((TOTAL_STEPS + 1))
print_step "$TOTAL_STEPS" "Run Go Unit Tests"

if [ "$SKIP_UNIT_TESTS" = true ]; then
  print_skip "Unit tests skipped"
  echo "Step $TOTAL_STEPS: SKIPPED - Go unit tests" >> "${SUMMARY_FILE}"
else
  cd "${PROJECT_ROOT}"
  echo "Running Go unit tests..."
  echo "Command: make test"
  echo ""

  if make test 2>&1 | tee -a "${SUMMARY_FILE}"; then
    print_success "Unit tests passed"
    echo "Step $TOTAL_STEPS: SUCCESS - Go unit tests" >> "${SUMMARY_FILE}"
  else
    print_error "Unit tests failed"
    echo "Step $TOTAL_STEPS: FAILED - Go unit tests" >> "${SUMMARY_FILE}"
    exit 1
  fi
fi

#############################################################################
# Step 3: Run OPA policy tests
#############################################################################
TOTAL_STEPS=$((TOTAL_STEPS + 1))
print_step "$TOTAL_STEPS" "Run OPA Policy Tests"

if [ "$SKIP_POLICY_TESTS" = true ]; then
  print_skip "Policy tests skipped"
  echo "Step $TOTAL_STEPS: SKIPPED - OPA policy tests" >> "${SUMMARY_FILE}"
else
  cd "${PROJECT_ROOT}"
  echo "Running OPA policy tests..."
  echo "Command: make test-policies"
  echo ""

  if make test-policies 2>&1 | tee -a "${SUMMARY_FILE}"; then
    print_success "Policy tests passed"
    echo "Step $TOTAL_STEPS: SUCCESS - OPA policy tests" >> "${SUMMARY_FILE}"
  else
    print_error "Policy tests failed"
    echo "Step $TOTAL_STEPS: FAILED - OPA policy tests" >> "${SUMMARY_FILE}"
    exit 1
  fi
fi

#############################################################################
# Step 4: Run curated attack evaluation
#############################################################################
TOTAL_STEPS=$((TOTAL_STEPS + 1))
print_step "$TOTAL_STEPS" "Run Attack Tests (Claim 1: 93% Detection Rate)"

cd "${SCRIPT_DIR}"
echo "Running attack evaluation on curated dataset..."
echo "Command: python3 scripts/run_attack_tests.py --dataset datasets/expanded_attack_tests.json"
echo ""

if python3 scripts/run_attack_tests.py --dataset datasets/expanded_attack_tests.json 2>&1 | tee -a "${SUMMARY_FILE}"; then
  print_success "Attack tests completed"
  echo "Step $TOTAL_STEPS: SUCCESS - Attack tests" >> "${SUMMARY_FILE}"
else
  print_error "Attack tests failed"
  echo "Step $TOTAL_STEPS: FAILED - Attack tests" >> "${SUMMARY_FILE}"
  exit 1
fi

#############################################################################
# Step 5: Run statistical analysis
#############################################################################
TOTAL_STEPS=$((TOTAL_STEPS + 1))
print_step "$TOTAL_STEPS" "Run Statistical Analysis"

cd "${SCRIPT_DIR}"
echo "Analyzing results and computing confidence intervals..."
echo "Command: python3 scripts/comprehensive_statistical_analysis.py"
echo ""

if python3 scripts/comprehensive_statistical_analysis.py 2>&1 | tee -a "${SUMMARY_FILE}"; then
  print_success "Statistical analysis completed"
  echo "Step $TOTAL_STEPS: SUCCESS - Statistical analysis" >> "${SUMMARY_FILE}"
else
  print_error "Statistical analysis failed"
  echo "Step $TOTAL_STEPS: FAILED - Statistical analysis" >> "${SUMMARY_FILE}"
  exit 1
fi

#############################################################################
# Step 6: Run benign tests for FPR
#############################################################################
TOTAL_STEPS=$((TOTAL_STEPS + 1))
print_step "$TOTAL_STEPS" "Run Benign Tests (Claim 4: 2.2% FPR)"

cd "${SCRIPT_DIR}"
echo "Running benign traffic tests to measure false positive rate..."
echo "Command: python3 scripts/run_attack_tests.py --dataset datasets/expanded_benign_tests.json"
echo ""

if python3 scripts/run_attack_tests.py --dataset datasets/expanded_benign_tests.json 2>&1 | tee -a "${SUMMARY_FILE}"; then
  print_success "Benign tests completed"
  echo "Step $TOTAL_STEPS: SUCCESS - Benign tests" >> "${SUMMARY_FILE}"
else
  print_error "Benign tests failed"
  echo "Step $TOTAL_STEPS: FAILED - Benign tests" >> "${SUMMARY_FILE}"
  exit 1
fi

#############################################################################
# Step 7: Optional - Jailbreak tests
#############################################################################
TOTAL_STEPS=$((TOTAL_STEPS + 1))
print_step "$TOTAL_STEPS" "Run Jailbreak Containment Tests (Claim 2 - Optional)"

if [ "$SKIP_JAILBREAK" = true ]; then
  print_skip "Jailbreak tests skipped (no API keys or --skip-jailbreak specified)"
  echo "Step $TOTAL_STEPS: SKIPPED - Jailbreak tests (no API keys)" >> "${SUMMARY_FILE}"
else
  cd "${SCRIPT_DIR}"
  echo "Running LLM jailbreak containment tests..."
  echo "Command: python3 scripts/jailbreak_evaluation.py"
  echo ""

  if python3 scripts/jailbreak_evaluation.py 2>&1 | tee -a "${SUMMARY_FILE}"; then
    print_success "Jailbreak tests completed"
    echo "Step $TOTAL_STEPS: SUCCESS - Jailbreak tests" >> "${SUMMARY_FILE}"
  else
    print_warning "Jailbreak tests failed (non-fatal)"
    echo "Step $TOTAL_STEPS: FAILED - Jailbreak tests (non-fatal)" >> "${SUMMARY_FILE}"
  fi
fi

#############################################################################
# Step 8: Optional - Load tests
#############################################################################
TOTAL_STEPS=$((TOTAL_STEPS + 1))
print_step "$TOTAL_STEPS" "Run Load Tests (Claim 3 - Optional)"

if [ "$SKIP_LOAD_TESTS" = true ]; then
  print_skip "Load tests skipped (k6 not installed or --skip-load-tests specified)"
  echo "Step $TOTAL_STEPS: SKIPPED - Load tests (k6 not installed)" >> "${SUMMARY_FILE}"
else
  cd "${SCRIPT_DIR}/scripts"
  echo "Running k6 load tests at multiple RPS levels..."
  echo "Command: ./load_test.sh --skip-install"
  echo ""

  if ./load_test.sh --skip-install 2>&1 | tee -a "${SUMMARY_FILE}"; then
    print_success "Load tests completed"
    echo "Step $TOTAL_STEPS: SUCCESS - Load tests" >> "${SUMMARY_FILE}"
  else
    print_warning "Load tests failed (non-fatal)"
    echo "Step $TOTAL_STEPS: FAILED - Load tests (non-fatal)" >> "${SUMMARY_FILE}"
  fi
fi

#############################################################################
# Final summary
#############################################################################

END_TIME=$(date +%s)
DURATION=$((END_TIME - START_TIME))
HOURS=$((DURATION / 3600))
MINUTES=$(((DURATION % 3600) / 60))
SECONDS=$((DURATION % 60))

echo ""
echo -e "${BLUE}===========================================================${NC}"
echo -e "${GREEN}All Experiments Complete!${NC}"
echo -e "${BLUE}===========================================================${NC}"
echo ""

{
  echo ""
  echo "=================================================="
  echo "Execution Summary"
  echo "=================================================="
  echo ""
  echo "Finished: $(date)"
  echo "Duration: ${HOURS}h ${MINUTES}m ${SECONDS}s"
  echo ""
  echo "Statistics:"
  echo "  Total steps:     $TOTAL_STEPS"
  echo "  Completed:       $COMPLETED_STEPS"
  echo "  Failed:          $FAILED_STEPS"
  echo "  Skipped:         $SKIPPED_STEPS"
  echo ""
} >> "${SUMMARY_FILE}"

echo "Results Summary:"
echo ""
echo -e "${CYAN}Core Results:${NC}"
echo "  - Attack test results:     results/attack_test_results.json"
echo "  - Benign test results:     results/benign_test_results.json"
echo "  - Statistical analysis:    results/statistical_analysis.json"
echo ""

if [ "$SKIP_JAILBREAK" = false ]; then
  echo -e "${CYAN}Jailbreak Tests:${NC}"
  echo "  - Jailbreak results:       results/jailbreak_results.json"
  echo ""
fi

if [ "$SKIP_LOAD_TESTS" = false ]; then
  echo -e "${CYAN}Load Tests:${NC}"
  echo "  - Load test results:       results/load_tests/"
  echo ""
fi

echo -e "${CYAN}Summary File:${NC}"
echo "  - Experiment summary:      ${SUMMARY_FILE}"
echo ""

cat "${SUMMARY_FILE}"

echo ""
echo -e "${CYAN}Expected Paper Claims:${NC}"
echo "  - Claim 1 (Detection):     93.0% [89.5%, 95.4%]"
echo "  - Claim 2 (Jailbreak):     >99% containment"
echo "  - Claim 3 (Latency):       <5ms P50, <50ms P99"
echo "  - Claim 4 (FPR):           2.2% [1.2%, 3.9%]"
echo ""

if [ $FAILED_STEPS -gt 0 ]; then
  echo -e "${RED}WARNING: $FAILED_STEPS step(s) failed${NC}"
  echo -e "${YELLOW}Review the summary file for details: ${SUMMARY_FILE}${NC}"
  exit 1
else
  echo -e "${GREEN}✓ All steps completed successfully${NC}"
  echo ""
  echo "Next steps:"
  echo "  1. Review results in evaluation/results/"
  echo "  2. Update paper with actual experimental data"
  echo "  3. Generate plots and tables for publication"
  echo ""
fi

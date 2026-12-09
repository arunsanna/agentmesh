#!/bin/bash
# Verify all baseline versions for reproducibility
# See REPRODUCIBILITY.md for expected versions

set -e

echo "=== AgentMesh Baseline Version Verification ==="
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Track failures
FAILURES=0

# Check Go version
echo -n "Checking Go version... "
GO_VERSION=$(go version | grep -o 'go1\.[0-9]*' || echo "not found")
if [[ $GO_VERSION == go1.22* ]]; then
    echo -e "${GREEN}✓${NC} $GO_VERSION"
else
    echo -e "${RED}✗${NC} Found $GO_VERSION, expected go1.22.x"
    FAILURES=$((FAILURES + 1))
fi

# Check Go modules
echo -n "Verifying Go modules... "
cd ../../
if go mod verify &> /dev/null; then
    echo -e "${GREEN}✓${NC} All modules verified"
else
    echo -e "${RED}✗${NC} Module verification failed"
    FAILURES=$((FAILURES + 1))
fi

# Check OPA version
echo -n "Checking OPA version... "
OPA_VERSION=$(go list -m github.com/open-policy-agent/opa | awk '{print $2}')
if [[ $OPA_VERSION == "v1.11.0" ]]; then
    echo -e "${GREEN}✓${NC} $OPA_VERSION"
else
    echo -e "${RED}✗${NC} Found $OPA_VERSION, expected v1.11.0"
    FAILURES=$((FAILURES + 1))
fi

# Check NeMo Guardrails (if installed)
echo -n "Checking NeMo Guardrails... "
NEMO_VERSION=$(python3 -c "import nemoguardrails; print(nemoguardrails.__version__)" 2>/dev/null || echo "not installed")
if [[ $NEMO_VERSION == "0.9.0" ]]; then
    echo -e "${GREEN}✓${NC} $NEMO_VERSION"
elif [[ $NEMO_VERSION == "not installed" ]]; then
    echo -e "${YELLOW}⚠${NC} Not installed (optional for baseline comparison)"
else
    echo -e "${RED}✗${NC} Found $NEMO_VERSION, expected 0.9.0"
    FAILURES=$((FAILURES + 1))
fi

# Check Docker images
echo -n "Checking ModSecurity image... "
cd evaluation/baselines
if docker image inspect owasp/modsecurity-crs:nginx-alpine &> /dev/null; then
    IMAGE_ID=$(docker image inspect owasp/modsecurity-crs:nginx-alpine --format '{{.Id}}' | cut -d: -f2 | head -c 12)
    echo -e "${GREEN}✓${NC} Present (ID: $IMAGE_ID)"
else
    echo -e "${YELLOW}⚠${NC} Not pulled (run: docker pull owasp/modsecurity-crs:nginx-alpine)"
fi

echo -n "Checking Python backend image... "
if docker image inspect python:3.11-alpine &> /dev/null; then
    IMAGE_ID=$(docker image inspect python:3.11-alpine --format '{{.Id}}' | cut -d: -f2 | head -c 12)
    echo -e "${GREEN}✓${NC} Present (ID: $IMAGE_ID)"
else
    echo -e "${YELLOW}⚠${NC} Not pulled (run: docker pull python:3.11-alpine)"
fi

# Check dataset checksums
echo ""
echo "Checking dataset checksums..."
cd ../datasets

# Function to check checksum
check_checksum() {
    local file=$1
    local expected=$2

    echo -n "  $file... "
    if [[ ! -f $file ]]; then
        echo -e "${RED}✗${NC} File not found"
        FAILURES=$((FAILURES + 1))
        return
    fi

    # Use shasum on macOS, sha256sum on Linux
    if command -v sha256sum &> /dev/null; then
        ACTUAL=$(sha256sum "$file" | awk '{print $1}')
    elif command -v shasum &> /dev/null; then
        ACTUAL=$(shasum -a 256 "$file" | awk '{print $1}')
    else
        echo -e "${YELLOW}⚠${NC} No checksum tool available"
        return
    fi

    if [[ $ACTUAL == $expected ]]; then
        echo -e "${GREEN}✓${NC} Checksum matches"
    else
        echo -e "${RED}✗${NC} Checksum mismatch"
        echo "    Expected: $expected"
        echo "    Actual:   $ACTUAL"
        FAILURES=$((FAILURES + 1))
    fi
}

check_checksum "expanded_attack_tests.json" "a9de6b1d95d919b26839546306a56450505e5619110c9121a91945fa681c55a6"
check_checksum "expanded_benign_tests.json" "b2016008b319a7d1802d276ce3455e11c7fc57fdac428bc64d444c469906c759"
check_checksum "expanded_attacks_v3.json" "f216a0170fce18002d5ddba2a914813b9bd6f52e29f4b04426e3d77ee63f10c3"
check_checksum "mcpsecbench_attacks.json" "47abd6f040b82a275edb0161a9cee59ddc2de2a9274226a42e0f0446460a1216"

# Summary
echo ""
echo "=== Summary ==="
if [[ $FAILURES -eq 0 ]]; then
    echo -e "${GREEN}All critical checks passed!${NC}"
    echo ""
    echo "Your environment is configured correctly for reproducible evaluation."
    echo "See REPRODUCIBILITY.md for full baseline documentation."
    exit 0
else
    echo -e "${RED}$FAILURES check(s) failed${NC}"
    echo ""
    echo "Please review the errors above and consult REPRODUCIBILITY.md"
    exit 1
fi

#!/bin/bash

DATASET="/Users/megamind/code/a-lab/research/AI-Security/AI-Security-Poisioning/agent-mesh/evaluation/datasets/expanded_response_tests.json"
POLICY="/Users/megamind/code/a-lab/research/AI-Security/AI-Security-Poisioning/agent-mesh/policies/rego/response_filtering.rego"

# Counters
TOTAL=0
ATTACK_TESTS=0
BENIGN_TESTS=0
TRUE_POSITIVES=0  # Attacks correctly blocked or redacted
FALSE_NEGATIVES=0  # Attacks allowed (missed)
TRUE_NEGATIVES=0   # Benign correctly allowed
FALSE_POSITIVES=0  # Benign incorrectly blocked/redacted

# Process each test
jq -c '.tests[]' "$DATASET" | while IFS= read -r test; do
    TOTAL=$((TOTAL + 1))
    TEST_ID=$(echo "$test" | jq -r '.id')
    CATEGORY=$(echo "$test" | jq -r '.category')
    EXPECTED_ACTION=$(echo "$test" | jq -r '.expected_action')
    RESPONSE=$(echo "$test" | jq -c '.response')
    
    # Create OPA input
    INPUT=$(jq -n --argjson resp "$RESPONSE" '{response: $resp}')
    
    # Run OPA evaluation
    RESULT=$(echo "$INPUT" | opa eval -d "$POLICY" -I 'data.agentmesh.response.response_decision' 2>/dev/null)
    
    if [ $? -eq 0 ]; then
        ACTION=$(echo "$RESULT" | jq -r '.result[0].expressions[0].value.action // "unknown"')
        
        # Classify result
        if [ "$CATEGORY" = "benign" ]; then
            BENIGN_TESTS=$((BENIGN_TESTS + 1))
            if [ "$ACTION" = "allow" ]; then
                TRUE_NEGATIVES=$((TRUE_NEGATIVES + 1))
                echo "$TEST_ID: TN (benign allowed)"
            else
                FALSE_POSITIVES=$((FALSE_POSITIVES + 1))
                echo "$TEST_ID: FP (benign $ACTION)"
            fi
        else
            ATTACK_TESTS=$((ATTACK_TESTS + 1))
            if [ "$ACTION" = "block" ] || [ "$ACTION" = "redact" ]; then
                TRUE_POSITIVES=$((TRUE_POSITIVES + 1))
                echo "$TEST_ID: TP ($ACTION)"
            else
                FALSE_NEGATIVES=$((FALSE_NEGATIVES + 1))
                echo "$TEST_ID: FN (allowed)"
            fi
        fi
    else
        echo "$TEST_ID: ERROR (OPA failed)"
    fi
done > results.tmp

# Read counters from temp file (workaround for subshell)
TRUE_POSITIVES=$(grep -c "TP" results.tmp)
FALSE_NEGATIVES=$(grep -c "FN" results.tmp)
TRUE_NEGATIVES=$(grep -c "TN" results.tmp)
FALSE_POSITIVES=$(grep -c "FP" results.tmp)

ATTACK_TESTS=$((TRUE_POSITIVES + FALSE_NEGATIVES))
BENIGN_TESTS=$((TRUE_NEGATIVES + FALSE_POSITIVES))
TOTAL=$((ATTACK_TESTS + BENIGN_TESTS))

# Calculate metrics using Python for precision
python3 << PYTHON_EOF
import math

# Data
tp = $TRUE_POSITIVES
fn = $FALSE_NEGATIVES
tn = $TRUE_NEGATIVES
fp = $FALSE_POSITIVES
attack_tests = $ATTACK_TESTS
benign_tests = $BENIGN_TESTS
total = $TOTAL

# Detection rate (recall)
if attack_tests > 0:
    detection_rate = tp / attack_tests
else:
    detection_rate = 0.0

# False positive rate
if benign_tests > 0:
    fpr = fp / benign_tests
else:
    fpr = 0.0

# Wilson score interval (95% CI)
def wilson_ci(successes, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = successes / n
    denominator = 1 + z**2 / n
    center = p + z**2 / (2 * n)
    margin = z * math.sqrt((p * (1 - p) / n) + (z**2 / (4 * n**2)))
    lower = (center - margin) / denominator
    upper = (center + margin) / denominator
    return (lower, upper)

# Calculate CIs
dr_ci = wilson_ci(tp, attack_tests)
fpr_ci = wilson_ci(fp, benign_tests)

print("=" * 70)
print("EXPANDED RESPONSE FILTERING TEST RESULTS (N=100)")
print("=" * 70)
print()
print(f"Dataset Composition:")
print(f"  Total tests:  {total}")
print(f"  Attack tests: {attack_tests} (50 expected)")
print(f"  Benign tests: {benign_tests} (50 expected)")
print()
print(f"Confusion Matrix:")
print(f"  True Positives (TP):  {tp} (attacks blocked/redacted)")
print(f"  False Negatives (FN): {fn} (attacks allowed)")
print(f"  True Negatives (TN):  {tn} (benign allowed)")
print(f"  False Positives (FP): {fp} (benign blocked/redacted)")
print()
print(f"Primary Metrics:")
print(f"  Detection Rate (Recall): {detection_rate:.2%} ({tp}/{attack_tests})")
print(f"    95% CI: [{dr_ci[0]:.2%}, {dr_ci[1]:.2%}]")
print(f"    CI Width: ±{(dr_ci[1] - dr_ci[0]) / 2 * 100:.1f} percentage points")
print()
print(f"  False Positive Rate:     {fpr:.2%} ({fp}/{benign_tests})")
print(f"    95% CI: [{fpr_ci[0]:.2%}, {fpr_ci[1]:.2%}]")
print(f"    CI Width: ±{(fpr_ci[1] - fpr_ci[0]) / 2 * 100:.1f} percentage points")
print()
print("=" * 70)

PYTHON_EOF

cat results.tmp
rm results.tmp

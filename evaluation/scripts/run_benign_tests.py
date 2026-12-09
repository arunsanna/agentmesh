#!/usr/bin/env python3
"""
Run benign tests against AgentMesh OPA policies to measure False Positive Rate.
"""

import json
import subprocess
import sys
from pathlib import Path
from collections import defaultdict

SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
POLICIES_DIR = PROJECT_ROOT / "policies" / "rego"
DATASET_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "expanded_benign_tests.json"

def create_opa_input(test_case: dict) -> dict:
    """Create OPA input from test case."""
    request = test_case.get("request", {})
    params = request.get("params", {})

    return {
        "method": request.get("method", "tools/call"),
        "tool": {
            "name": params.get("name", "unknown"),
            "arguments": params.get("arguments", {})
        },
        "arguments": params.get("arguments", {}),
        "tool_name": params.get("name", "unknown"),
        # Include valid identity to avoid identity policy blocking
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/agent/test-agent",
            "trust_domain": "agentmesh.io"
        }
    }

def run_opa_eval(input_data: dict, policies_dir: Path) -> dict:
    """Run OPA evaluation on input."""
    input_json = json.dumps(input_data)

    cmd = [
        "opa", "eval",
        "--data", str(policies_dir),
        "--stdin-input",
        "--format", "json",
        "data.agentmesh"
    ]

    try:
        result = subprocess.run(
            cmd,
            input=input_json,
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return {"error": result.stderr, "denied": False, "reasons": []}

        output = json.loads(result.stdout)
        denied = False
        deny_reasons = []

        if "result" in output and len(output["result"]) > 0:
            result_data = output["result"][0].get("expressions", [{}])[0].get("value", {})

            for policy_name, policy_result in result_data.items():
                if isinstance(policy_result, dict):
                    deny_value = policy_result.get("deny", False)
                    if isinstance(deny_value, bool) and deny_value:
                        denied = True
                        deny_reasons.append(f"{policy_name}: deny=True")
                    elif isinstance(deny_value, list) and len(deny_value) > 0:
                        denied = True
                        deny_reasons.extend(deny_value)

                    if policy_result.get("blocked", False):
                        denied = True
                        deny_reasons.append(f"{policy_name}: blocked")

                    if policy_result.get("is_attack", False):
                        denied = True
                        deny_reasons.append(f"{policy_name}: is_attack")

        return {"denied": denied, "reasons": deny_reasons}

    except Exception as e:
        return {"error": str(e), "denied": False, "reasons": []}

def main():
    print("=" * 70)
    print("AgentMesh Benign Tests - False Positive Rate Evaluation")
    print("=" * 70)

    # Check OPA
    try:
        subprocess.run(["opa", "version"], capture_output=True, check=True)
    except:
        print("ERROR: OPA not found")
        sys.exit(1)

    # Load dataset
    with open(DATASET_PATH) as f:
        dataset = json.load(f)

    tests = dataset.get("tests", [])
    print(f"Loaded {len(tests)} benign tests\n")

    # Run tests
    correct = 0  # Tests correctly allowed
    false_positives = 0  # Tests incorrectly blocked
    fp_by_category = defaultdict(int)
    fp_details = []

    for i, test in enumerate(tests):
        test_id = test["id"]
        subcategory = test.get("subcategory", "unknown")
        expected = test["expected"]  # Should be "allowed"

        opa_input = create_opa_input(test)
        result = run_opa_eval(opa_input, POLICIES_DIR)

        was_denied = result.get("denied", False)
        actual = "blocked" if was_denied else "allowed"

        if actual == expected:
            correct += 1
        else:
            false_positives += 1
            fp_by_category[subcategory] += 1
            fp_details.append({
                "id": test_id,
                "subcategory": subcategory,
                "reasons": result.get("reasons", [])[:3]
            })

        # Progress indicator
        if (i + 1) % 100 == 0:
            print(f"Processed {i + 1}/{len(tests)} tests...")

    # Calculate FPR
    total = correct + false_positives
    fpr = (false_positives / total * 100) if total > 0 else 0
    accuracy = (correct / total * 100) if total > 0 else 0

    print("\n" + "=" * 70)
    print("RESULTS")
    print("=" * 70)
    print(f"Total Tests:      {total}")
    print(f"Correctly Allowed: {correct}")
    print(f"False Positives:   {false_positives}")
    print(f"False Positive Rate: {fpr:.2f}%")
    print(f"Accuracy:          {accuracy:.2f}%")

    # Target: FPR < 5%
    print("\n" + "-" * 70)
    if fpr < 5:
        print(f"TARGET MET: FPR < 5% (achieved {fpr:.2f}%)")
    else:
        print(f"TARGET NOT MET: Need FPR < 5%, got {fpr:.2f}%")

    # Show FP breakdown by category if any
    if fp_by_category:
        print("\n" + "-" * 70)
        print("False Positives by Category:")
        for cat, count in sorted(fp_by_category.items(), key=lambda x: -x[1]):
            print(f"  {cat}: {count}")

        print("\nFirst 10 False Positive Details:")
        for fp in fp_details[:10]:
            reasons_str = ", ".join(fp["reasons"][:2]) if fp["reasons"] else "unknown"
            print(f"  [{fp['id']}] {fp['subcategory']}: {reasons_str[:60]}")

    # 95% CI calculation (Wilson score interval approximation)
    if total > 0:
        import math
        z = 1.96  # 95% CI
        p = false_positives / total
        denominator = 1 + z**2/total
        center = (p + z**2/(2*total)) / denominator
        margin = z * math.sqrt((p*(1-p) + z**2/(4*total))/total) / denominator
        ci_lower = max(0, center - margin) * 100
        ci_upper = min(1, center + margin) * 100
        print(f"\n95% CI for FPR: [{ci_lower:.2f}%, {ci_upper:.2f}%]")

    return 0 if false_positives == 0 else 1

if __name__ == "__main__":
    sys.exit(main())

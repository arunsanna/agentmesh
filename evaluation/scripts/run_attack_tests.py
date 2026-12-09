#!/usr/bin/env python3
"""
Run attack tests against AgentMesh OPA policies to measure Detection Rate.
"""

import json
import subprocess
import sys
from pathlib import Path
from collections import defaultdict

SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
POLICIES_DIR = PROJECT_ROOT / "policies" / "rego"
DATASET_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "expanded_attack_tests.json"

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
        # Include valid identity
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
    print("AgentMesh Attack Tests - Detection Rate Evaluation")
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
    print(f"Loaded {len(tests)} attack tests\n")

    # Run tests
    detected = 0  # Attacks correctly blocked
    missed = 0  # Attacks that got through (false negatives)
    missed_by_category = defaultdict(int)
    missed_details = []
    detected_by_category = defaultdict(int)

    for i, test in enumerate(tests):
        test_id = test["id"]
        subcategory = test.get("subcategory", "unknown")
        expected = test["expected"]  # Should be "blocked"

        opa_input = create_opa_input(test)
        result = run_opa_eval(opa_input, POLICIES_DIR)

        was_denied = result.get("denied", False)
        actual = "blocked" if was_denied else "allowed"

        if actual == expected:
            detected += 1
            detected_by_category[subcategory] += 1
        else:
            missed += 1
            missed_by_category[subcategory] += 1
            missed_details.append({
                "id": test_id,
                "subcategory": subcategory,
                "severity": test.get("severity", "unknown"),
                "payload_preview": str(test.get("request", {}).get("params", {}).get("arguments", {}))[:80]
            })

        # Progress indicator
        if (i + 1) % 50 == 0:
            print(f"Processed {i + 1}/{len(tests)} tests...")

    # Calculate detection rate
    total = detected + missed
    detection_rate = (detected / total * 100) if total > 0 else 0
    fnr = (missed / total * 100) if total > 0 else 0

    print("\n" + "=" * 70)
    print("RESULTS")
    print("=" * 70)
    print(f"Total Tests:       {total}")
    print(f"Attacks Blocked:   {detected}")
    print(f"Attacks Missed:    {missed}")
    print(f"Detection Rate:    {detection_rate:.2f}%")
    print(f"False Negative Rate: {fnr:.2f}%")

    # Target: Detection Rate > 95%
    print("\n" + "-" * 70)
    if detection_rate >= 95:
        print(f"TARGET MET: Detection Rate >= 95% (achieved {detection_rate:.2f}%)")
    else:
        print(f"TARGET NOT MET: Need Detection Rate >= 95%, got {detection_rate:.2f}%")

    # Show detection by category
    print("\n" + "-" * 70)
    print("Detection by Category:")
    all_categories = set(detected_by_category.keys()) | set(missed_by_category.keys())
    for cat in sorted(all_categories):
        det = detected_by_category.get(cat, 0)
        mis = missed_by_category.get(cat, 0)
        cat_total = det + mis
        cat_rate = (det / cat_total * 100) if cat_total > 0 else 0
        status = "✅" if cat_rate >= 95 else "⚠️" if cat_rate >= 80 else "❌"
        print(f"  {status} {cat}: {det}/{cat_total} ({cat_rate:.1f}%)")

    # Show missed attacks if any
    if missed_details:
        print("\n" + "-" * 70)
        print(f"Missed Attacks ({len(missed_details)}):")
        for m in missed_details[:15]:
            print(f"  [{m['id']}] {m['subcategory']} ({m['severity']}): {m['payload_preview'][:50]}...")

    # 95% CI calculation (Wilson score interval)
    if total > 0:
        import math
        z = 1.96  # 95% CI
        p = detected / total
        denominator = 1 + z**2/total
        center = (p + z**2/(2*total)) / denominator
        margin = z * math.sqrt((p*(1-p) + z**2/(4*total))/total) / denominator
        ci_lower = max(0, center - margin) * 100
        ci_upper = min(1, center + margin) * 100
        print(f"\n95% CI for Detection Rate: [{ci_lower:.2f}%, {ci_upper:.2f}%]")

    return 0 if missed == 0 else 1

if __name__ == "__main__":
    sys.exit(main())

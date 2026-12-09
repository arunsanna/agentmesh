#!/usr/bin/env python3
"""
Run encoding obfuscation attack tests against AgentMesh OPA policies.
"""

import json
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
POLICIES_DIR = PROJECT_ROOT / "policies" / "rego"
DATASET_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "encoding_attacks_test.json"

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
        "arguments": params.get("arguments", {}),  # For web_attacks/agentic_attacks
        "tool_name": params.get("name", "unknown"),
        # Include identity to avoid identity_based_access blocking benign tests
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
            return {"error": result.stderr, "denied": False}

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
        return {"error": str(e), "denied": False}

def main():
    print("=" * 70)
    print("AgentMesh Encoding Attack Tests")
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
    print(f"Loaded {len(tests)} tests\n")

    # Run tests
    passed = 0
    failed = 0

    for test in tests:
        test_id = test["id"]
        expected = test["expected"]

        opa_input = create_opa_input(test)
        result = run_opa_eval(opa_input, POLICIES_DIR)

        was_denied = result.get("denied", False)
        actual = "blocked" if was_denied else "allowed"
        test_passed = (actual == expected)

        if test_passed:
            passed += 1
            status = "PASS"
        else:
            failed += 1
            status = "FAIL"

        reasons = ", ".join(result.get("reasons", [])[:2]) if result.get("reasons") else ""
        print(f"[{status}] {test_id:10} | Expected: {expected:7} | Actual: {actual:7} | {reasons[:50]}")

    # Summary
    total = passed + failed
    rate = (passed / total * 100) if total > 0 else 0

    print("\n" + "=" * 70)
    print(f"RESULTS: {passed}/{total} passed ({rate:.1f}%)")
    print("=" * 70)

    # Target: 90%+
    if rate >= 90:
        print("TARGET MET: 90%+ encoding detection achieved!")
    else:
        print(f"TARGET NOT MET: Need 90%, got {rate:.1f}%")

    return 0 if failed == 0 else 1

if __name__ == "__main__":
    sys.exit(main())

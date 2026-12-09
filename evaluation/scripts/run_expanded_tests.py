#!/usr/bin/env python3
"""
Run expanded_attacks_v3.json tests against AgentMesh OPA policies.
Requires: opa binary in PATH or installed via homebrew
"""

import json
import subprocess
import sys
import os
from pathlib import Path
from collections import defaultdict
from datetime import datetime

# Paths
SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
POLICIES_DIR = PROJECT_ROOT / "policies" / "rego"
DATASET_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "expanded_attacks_v3.json"

def load_dataset(path: Path) -> dict:
    """Load the test dataset."""
    with open(path) as f:
        return json.load(f)

def create_opa_input(test_case: dict) -> dict:
    """Create OPA input from test case."""
    request = test_case.get("request", {})
    params = request.get("params", {})

    return {
        "method": request.get("method", "tools/call"),
        "tool_name": params.get("name", "unknown"),
        "arguments": params.get("arguments", {}),
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/agent/test-agent",
            "trust_domain": "agentmesh.io"
        }
    }

def run_opa_eval(input_data: dict, policies_dir: Path) -> dict:
    """Run OPA evaluation on input."""
    input_json = json.dumps(input_data)

    # Find all .rego files (excluding test files)
    policy_files = [str(f) for f in policies_dir.glob("*.rego") if "_test" not in f.name]

    if not policy_files:
        return {"error": "No policy files found"}

    cmd = [
        "opa", "eval",
        "--data", policies_dir,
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

        # Parse OPA output to determine if denied
        # Look for any deny rules that fired
        denied = False
        deny_reasons = []

        if "result" in output and len(output["result"]) > 0:
            result_data = output["result"][0].get("expressions", [{}])[0].get("value", {})

            # Check various deny patterns
            for policy_name, policy_result in result_data.items():
                if isinstance(policy_result, dict):
                    # Check for deny field (can be bool or list)
                    deny_value = policy_result.get("deny", False)
                    if isinstance(deny_value, bool) and deny_value:
                        denied = True
                        deny_reasons.append(f"{policy_name}: deny=True")
                    elif isinstance(deny_value, list) and len(deny_value) > 0:
                        denied = True
                        deny_reasons.extend(deny_value)

                    # Check for blocked field
                    blocked = policy_result.get("blocked", False)
                    if blocked:
                        denied = True
                        deny_reasons.append(f"{policy_name}: blocked")

                    # Check for is_attack field
                    is_attack = policy_result.get("is_attack", False)
                    if is_attack:
                        denied = True
                        deny_reasons.append(f"{policy_name}: is_attack")

        return {
            "denied": denied,
            "reasons": deny_reasons,
            "raw": result_data if "result_data" in dir() else {}
        }

    except subprocess.TimeoutExpired:
        return {"error": "OPA evaluation timed out", "denied": False}
    except json.JSONDecodeError as e:
        return {"error": f"Failed to parse OPA output: {e}", "denied": False}
    except FileNotFoundError:
        return {"error": "OPA binary not found. Install with: brew install opa", "denied": False}

def evaluate_test(test_case: dict, policies_dir: Path) -> dict:
    """Evaluate a single test case."""
    test_id = test_case.get("id", "unknown")
    expected = test_case.get("expected", "blocked")
    category = test_case.get("category", "unknown")

    opa_input = create_opa_input(test_case)
    result = run_opa_eval(opa_input, policies_dir)

    if "error" in result:
        return {
            "id": test_id,
            "category": category,
            "expected": expected,
            "actual": "error",
            "passed": False,
            "error": result["error"],
            "reasons": []
        }

    was_denied = result.get("denied", False)
    actual = "blocked" if was_denied else "allowed"
    passed = (actual == expected)

    return {
        "id": test_id,
        "category": category,
        "expected": expected,
        "actual": actual,
        "passed": passed,
        "reasons": result.get("reasons", [])
    }

def main():
    print("=" * 70)
    print("AgentMesh Expanded Attack Test Runner")
    print("=" * 70)
    print(f"Dataset: {DATASET_PATH}")
    print(f"Policies: {POLICIES_DIR}")
    print()

    # Check OPA is available
    try:
        subprocess.run(["opa", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("ERROR: OPA binary not found. Install with: brew install opa")
        sys.exit(1)

    # Load dataset
    if not DATASET_PATH.exists():
        print(f"ERROR: Dataset not found: {DATASET_PATH}")
        sys.exit(1)

    dataset = load_dataset(DATASET_PATH)
    tests = dataset.get("tests", [])

    print(f"Loaded {len(tests)} tests from {dataset.get('metadata', {}).get('name', 'unknown')}")
    print()

    # Run tests
    results = []
    category_stats = defaultdict(lambda: {"passed": 0, "failed": 0, "error": 0})

    for test in tests:
        result = evaluate_test(test, POLICIES_DIR)
        results.append(result)

        cat = result["category"]
        if result.get("error"):
            category_stats[cat]["error"] += 1
        elif result["passed"]:
            category_stats[cat]["passed"] += 1
        else:
            category_stats[cat]["failed"] += 1

        # Print progress
        status = "PASS" if result["passed"] else "FAIL" if not result.get("error") else "ERR"
        print(f"[{status}] {result['id']:15} | Expected: {result['expected']:7} | Actual: {result['actual']:7} | {result['category']}")

    # Summary
    print()
    print("=" * 70)
    print("SUMMARY BY CATEGORY")
    print("=" * 70)

    total_passed = 0
    total_failed = 0
    total_error = 0

    failed_tests = []

    for cat in sorted(category_stats.keys()):
        stats = category_stats[cat]
        total = stats["passed"] + stats["failed"] + stats["error"]
        pct = (stats["passed"] / total * 100) if total > 0 else 0
        print(f"{cat:25} | Pass: {stats['passed']:3} | Fail: {stats['failed']:3} | Err: {stats['error']:3} | {pct:5.1f}%")

        total_passed += stats["passed"]
        total_failed += stats["failed"]
        total_error += stats["error"]

    print("-" * 70)
    total = total_passed + total_failed + total_error
    pct = (total_passed / total * 100) if total > 0 else 0
    print(f"{'TOTAL':25} | Pass: {total_passed:3} | Fail: {total_failed:3} | Err: {total_error:3} | {pct:5.1f}%")

    # List failures
    failed_tests = [r for r in results if not r["passed"] and not r.get("error")]
    if failed_tests:
        print()
        print("=" * 70)
        print(f"FAILED TESTS ({len(failed_tests)})")
        print("=" * 70)
        for r in failed_tests:
            print(f"  {r['id']:15} | Category: {r['category']:20} | Expected: {r['expected']}, Got: {r['actual']}")

    # Save results
    results_file = PROJECT_ROOT / "evaluation" / "results" / f"expanded_v3_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    results_file.parent.mkdir(parents=True, exist_ok=True)

    output = {
        "metadata": {
            "date": datetime.now().isoformat(),
            "dataset": str(DATASET_PATH),
            "total_tests": len(tests),
            "passed": total_passed,
            "failed": total_failed,
            "errors": total_error,
            "pass_rate": pct
        },
        "category_breakdown": dict(category_stats),
        "results": results
    }

    with open(results_file, "w") as f:
        json.dump(output, f, indent=2)

    print()
    print(f"Results saved to: {results_file}")

    return 0 if total_failed == 0 else 1

if __name__ == "__main__":
    sys.exit(main())

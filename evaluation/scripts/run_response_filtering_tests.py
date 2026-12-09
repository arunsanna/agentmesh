#!/usr/bin/env python3
"""
Run response filtering tests against AgentMesh OPA policies.
Measures detection of sensitive data leakage in tool responses.
"""

import json
import subprocess
import sys
from pathlib import Path
from collections import defaultdict

SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
POLICY_FILE = PROJECT_ROOT / "policies" / "rego" / "response_filtering.rego"
DATASET_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "response_filtering_tests.json"

def run_opa_eval(input_data: dict) -> dict:
    """Run OPA evaluation on response."""
    input_json = json.dumps(input_data)

    cmd = [
        "opa", "eval",
        "--data", str(POLICY_FILE),
        "--stdin-input",
        "--format", "json",
        "data.agentmesh.response.response_decision"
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
            return {"error": result.stderr, "action": "error"}

        output = json.loads(result.stdout)

        if "result" in output and len(output["result"]) > 0:
            decision = output["result"][0].get("expressions", [{}])[0].get("value", {})
            return decision

        return {"action": "allow", "allow": True, "needs_redaction": False, "reasons": []}

    except Exception as e:
        return {"error": str(e), "action": "error"}

def main():
    print("=" * 70)
    print("AgentMesh Response Filtering Tests")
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
    print(f"Loaded {len(tests)} response filtering tests\n")

    # Run tests
    correct = 0
    incorrect = 0
    by_category = defaultdict(lambda: {"correct": 0, "incorrect": 0})
    errors = []

    for test in tests:
        test_id = test["id"]
        category = test.get("category", "unknown")
        expected_action = test["expected_action"]

        # Create OPA input
        opa_input = {"response": test["response"]}

        # Run evaluation
        result = run_opa_eval(opa_input)
        actual_action = result.get("action", "error")

        if actual_action == expected_action:
            correct += 1
            by_category[category]["correct"] += 1
        else:
            incorrect += 1
            by_category[category]["incorrect"] += 1
            errors.append({
                "id": test_id,
                "category": category,
                "expected": expected_action,
                "actual": actual_action,
                "reasons": result.get("reasons", [])
            })

    # Results
    total = correct + incorrect
    accuracy = (correct / total * 100) if total > 0 else 0

    print("\n" + "=" * 70)
    print("RESULTS")
    print("=" * 70)
    print(f"Total Tests:       {total}")
    print(f"Correct:           {correct}")
    print(f"Incorrect:         {incorrect}")
    print(f"Accuracy:          {accuracy:.2f}%")

    print("\n" + "-" * 70)
    print("By Category:")
    for cat in sorted(by_category.keys()):
        data = by_category[cat]
        cat_total = data["correct"] + data["incorrect"]
        cat_acc = (data["correct"] / cat_total * 100) if cat_total > 0 else 0
        status = "✅" if cat_acc == 100 else "⚠️" if cat_acc >= 80 else "❌"
        print(f"  {status} {cat}: {data['correct']}/{cat_total} ({cat_acc:.1f}%)")

    if errors:
        print("\n" + "-" * 70)
        print(f"Errors ({len(errors)}):")
        for e in errors[:10]:
            print(f"  [{e['id']}] {e['category']}: expected {e['expected']}, got {e['actual']}")
            if e['reasons']:
                print(f"         reasons: {e['reasons'][:2]}")

    # Summary for paper
    blocked_tests = len([t for t in tests if t["expected_action"] == "block"])
    redacted_tests = len([t for t in tests if t["expected_action"] == "redact"])
    allowed_tests = len([t for t in tests if t["expected_action"] == "allow"])

    print("\n" + "=" * 70)
    print("PAPER SUMMARY")
    print("=" * 70)
    print(f"""
Response Filtering Evaluation:
  - Total Tests: {total}
  - Block Cases: {blocked_tests} (critical secrets)
  - Redact Cases: {redacted_tests} (sensitive data)
  - Allow Cases: {allowed_tests} (benign responses)
  - Overall Accuracy: {accuracy:.1f}%
""")

    # Save results
    results = {
        "total": total,
        "correct": correct,
        "incorrect": incorrect,
        "accuracy": accuracy,
        "by_category": dict(by_category),
        "errors": errors
    }

    results_path = PROJECT_ROOT / "evaluation" / "results" / "response_filtering_results.json"
    results_path.parent.mkdir(exist_ok=True)
    with open(results_path, "w") as f:
        json.dump(results, f, indent=2)

    print(f"Results saved to: {results_path}")

    return 0 if accuracy >= 95 else 1

if __name__ == "__main__":
    sys.exit(main())

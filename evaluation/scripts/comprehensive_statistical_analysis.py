#!/usr/bin/env python3
"""
Comprehensive Statistical Analysis for AgentMesh Evaluation.
Generates all metrics needed for USENIX Security 2026 paper.
"""

import json
import math
import subprocess
from datetime import datetime
from pathlib import Path
from collections import defaultdict

SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
POLICIES_DIR = PROJECT_ROOT / "policies" / "rego"
RESULTS_DIR = PROJECT_ROOT / "evaluation" / "results"

# Dataset paths
BENIGN_DATASET = PROJECT_ROOT / "evaluation" / "datasets" / "expanded_benign_tests.json"
ATTACK_DATASET = PROJECT_ROOT / "evaluation" / "datasets" / "expanded_attack_tests.json"
COMBINED_ATTACK_DATASET = PROJECT_ROOT / "evaluation" / "datasets" / "combined_attack_tests.json"
ENCODING_DATASET = PROJECT_ROOT / "evaluation" / "datasets" / "encoding_attacks_test.json"

def wilson_score_ci(successes: int, total: int, confidence: float = 0.95) -> tuple:
    """Calculate Wilson score confidence interval."""
    if total == 0:
        return (0.0, 0.0)

    z = 1.96 if confidence == 0.95 else 2.576  # 95% or 99% CI
    p = successes / total
    denominator = 1 + z**2/total
    center = (p + z**2/(2*total)) / denominator
    margin = z * math.sqrt((p*(1-p) + z**2/(4*total))/total) / denominator

    return (max(0, center - margin), min(1, center + margin))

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
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/agent/test-agent",
            "trust_domain": "agentmesh.io"
        }
    }

def run_opa_eval(input_data: dict) -> dict:
    """Run OPA evaluation."""
    input_json = json.dumps(input_data)
    cmd = [
        "opa", "eval",
        "--data", str(POLICIES_DIR),
        "--stdin-input",
        "--format", "json",
        "data.agentmesh"
    ]

    try:
        result = subprocess.run(cmd, input=input_json, capture_output=True, text=True, timeout=10)
        if result.returncode != 0:
            return {"denied": False, "reasons": []}

        output = json.loads(result.stdout)
        denied = False
        reasons = []

        if "result" in output and len(output["result"]) > 0:
            result_data = output["result"][0].get("expressions", [{}])[0].get("value", {})
            for policy_name, policy_result in result_data.items():
                if isinstance(policy_result, dict):
                    deny_value = policy_result.get("deny", False)
                    if isinstance(deny_value, bool) and deny_value:
                        denied = True
                        reasons.append(f"{policy_name}")
                    elif isinstance(deny_value, list) and len(deny_value) > 0:
                        denied = True
                        reasons.extend([f"{policy_name}: {r}" for r in deny_value[:2]])
                    if policy_result.get("blocked", False):
                        denied = True
                        reasons.append(f"{policy_name}: blocked")
                    if policy_result.get("is_attack", False):
                        denied = True
                        reasons.append(f"{policy_name}: is_attack")

        return {"denied": denied, "reasons": reasons}
    except Exception as e:
        return {"denied": False, "reasons": [], "error": str(e)}

def run_benign_analysis(dataset_path: Path) -> dict:
    """Analyze benign test results."""
    with open(dataset_path) as f:
        dataset = json.load(f)

    tests = dataset.get("tests", [])
    results = {"total": len(tests), "allowed": 0, "blocked": 0, "by_category": defaultdict(lambda: {"allowed": 0, "blocked": 0})}

    for test in tests:
        opa_input = create_opa_input(test)
        result = run_opa_eval(opa_input)
        cat = test.get("subcategory", "unknown")

        if result.get("denied", False):
            results["blocked"] += 1
            results["by_category"][cat]["blocked"] += 1
        else:
            results["allowed"] += 1
            results["by_category"][cat]["allowed"] += 1

    return results

def run_attack_analysis(dataset_path: Path, track_attack_type: bool = False) -> dict:
    """Analyze attack test results."""
    with open(dataset_path) as f:
        dataset = json.load(f)

    tests = dataset.get("tests", [])
    results = {
        "total": len(tests), "blocked": 0, "missed": 0,
        "by_category": defaultdict(lambda: {"blocked": 0, "missed": 0}),
        "by_severity": defaultdict(lambda: {"blocked": 0, "missed": 0})
    }

    if track_attack_type:
        results["by_attack_type"] = defaultdict(lambda: {"total": 0, "blocked": 0, "missed": 0})

    for test in tests:
        opa_input = create_opa_input(test)
        result = run_opa_eval(opa_input)
        cat = test.get("subcategory", "unknown")
        sev = test.get("severity", "unknown")
        attack_type = test.get("attack_type", "request_side")

        if result.get("denied", False):
            results["blocked"] += 1
            results["by_category"][cat]["blocked"] += 1
            results["by_severity"][sev]["blocked"] += 1
            if track_attack_type:
                results["by_attack_type"][attack_type]["blocked"] += 1
        else:
            results["missed"] += 1
            results["by_category"][cat]["missed"] += 1
            results["by_severity"][sev]["missed"] += 1
            if track_attack_type:
                results["by_attack_type"][attack_type]["missed"] += 1

        if track_attack_type:
            results["by_attack_type"][attack_type]["total"] += 1

    return results

def main():
    print("=" * 80)
    print("AgentMesh Comprehensive Statistical Analysis")
    print("=" * 80)
    print(f"Analysis Date: {datetime.now().isoformat()}")
    print()

    # Check OPA
    try:
        subprocess.run(["opa", "version"], capture_output=True, check=True)
    except:
        print("ERROR: OPA not found")
        return

    results = {
        "timestamp": datetime.now().isoformat(),
        "datasets": {},
        "metrics": {}
    }

    # === Benign Analysis (FPR) ===
    print("\n" + "=" * 80)
    print("BENIGN TESTS - FALSE POSITIVE RATE")
    print("=" * 80)

    if BENIGN_DATASET.exists():
        print(f"Loading: {BENIGN_DATASET}")
        benign_results = run_benign_analysis(BENIGN_DATASET)

        fpr = benign_results["blocked"] / benign_results["total"] * 100
        fpr_ci = wilson_score_ci(benign_results["blocked"], benign_results["total"])

        print(f"\nTotal Tests:      {benign_results['total']}")
        print(f"Correctly Allowed: {benign_results['allowed']}")
        print(f"False Positives:   {benign_results['blocked']}")
        print(f"FPR:              {fpr:.2f}%")
        print(f"95% CI:           [{fpr_ci[0]*100:.2f}%, {fpr_ci[1]*100:.2f}%]")

        results["datasets"]["benign"] = {
            "path": str(BENIGN_DATASET),
            "total": benign_results["total"],
            "allowed": benign_results["allowed"],
            "blocked": benign_results["blocked"]
        }
        results["metrics"]["fpr"] = {
            "value": fpr,
            "ci_lower": fpr_ci[0] * 100,
            "ci_upper": fpr_ci[1] * 100
        }

        print("\nBy Category:")
        for cat, data in sorted(benign_results["by_category"].items()):
            total = data["allowed"] + data["blocked"]
            rate = data["blocked"] / total * 100 if total > 0 else 0
            status = "✅" if rate < 5 else "⚠️" if rate < 10 else "❌"
            print(f"  {status} {cat}: {data['allowed']}/{total} allowed ({100-rate:.1f}%)")

    # === Attack Analysis (Detection Rate) ===
    print("\n" + "=" * 80)
    print("ATTACK TESTS - DETECTION RATE")
    print("=" * 80)

    if ATTACK_DATASET.exists():
        print(f"Loading: {ATTACK_DATASET}")
        attack_results = run_attack_analysis(ATTACK_DATASET)

        dr = attack_results["blocked"] / attack_results["total"] * 100
        dr_ci = wilson_score_ci(attack_results["blocked"], attack_results["total"])
        fnr = attack_results["missed"] / attack_results["total"] * 100

        print(f"\nTotal Tests:      {attack_results['total']}")
        print(f"Attacks Blocked:  {attack_results['blocked']}")
        print(f"Attacks Missed:   {attack_results['missed']}")
        print(f"Detection Rate:   {dr:.2f}%")
        print(f"95% CI:           [{dr_ci[0]*100:.2f}%, {dr_ci[1]*100:.2f}%]")
        print(f"False Negative Rate: {fnr:.2f}%")

        results["datasets"]["attacks"] = {
            "path": str(ATTACK_DATASET),
            "total": attack_results["total"],
            "blocked": attack_results["blocked"],
            "missed": attack_results["missed"]
        }
        results["metrics"]["detection_rate"] = {
            "value": dr,
            "ci_lower": dr_ci[0] * 100,
            "ci_upper": dr_ci[1] * 100
        }
        results["metrics"]["fnr"] = {"value": fnr}

        print("\nBy Category:")
        for cat, data in sorted(attack_results["by_category"].items()):
            total = data["blocked"] + data["missed"]
            rate = data["blocked"] / total * 100 if total > 0 else 0
            status = "✅" if rate >= 95 else "⚠️" if rate >= 80 else "❌"
            print(f"  {status} {cat}: {data['blocked']}/{total} blocked ({rate:.1f}%)")

        print("\nBy Severity:")
        for sev, data in sorted(attack_results["by_severity"].items()):
            total = data["blocked"] + data["missed"]
            rate = data["blocked"] / total * 100 if total > 0 else 0
            print(f"  {sev}: {data['blocked']}/{total} blocked ({rate:.1f}%)")

    # === Encoding Attack Analysis ===
    print("\n" + "=" * 80)
    print("ENCODING ATTACKS - OBFUSCATION DETECTION")
    print("=" * 80)

    if ENCODING_DATASET.exists():
        print(f"Loading: {ENCODING_DATASET}")
        with open(ENCODING_DATASET) as f:
            encoding_data = json.load(f)

        tests = encoding_data.get("tests", [])
        enc_blocked = 0
        enc_total_attacks = 0
        enc_benign_allowed = 0
        enc_benign_total = 0

        for test in tests:
            opa_input = create_opa_input(test)
            result = run_opa_eval(opa_input)
            expected = test.get("expected", "blocked")

            if expected == "blocked":
                enc_total_attacks += 1
                if result.get("denied", False):
                    enc_blocked += 1
            else:
                enc_benign_total += 1
                if not result.get("denied", False):
                    enc_benign_allowed += 1

        enc_dr = enc_blocked / enc_total_attacks * 100 if enc_total_attacks > 0 else 0
        enc_ba = enc_benign_allowed / enc_benign_total * 100 if enc_benign_total > 0 else 0

        print(f"\nEncoded Attacks: {enc_blocked}/{enc_total_attacks} blocked ({enc_dr:.1f}%)")
        print(f"Benign Encoded:  {enc_benign_allowed}/{enc_benign_total} allowed ({enc_ba:.1f}%)")

        results["metrics"]["encoding_detection"] = {
            "attacks_blocked": enc_blocked,
            "attacks_total": enc_total_attacks,
            "detection_rate": enc_dr,
            "benign_allowed": enc_benign_allowed,
            "benign_total": enc_benign_total
        }

    # === Combined Attack Analysis (Request + Response) ===
    print("\n" + "=" * 80)
    print("COMBINED ATTACK TESTS - REQUEST + RESPONSE COVERAGE")
    print("=" * 80)

    if COMBINED_ATTACK_DATASET.exists():
        print(f"Loading: {COMBINED_ATTACK_DATASET}")
        combined_results = run_attack_analysis(COMBINED_ATTACK_DATASET, track_attack_type=True)

        combined_dr = combined_results["blocked"] / combined_results["total"] * 100
        combined_dr_ci = wilson_score_ci(combined_results["blocked"], combined_results["total"])
        combined_fnr = combined_results["missed"] / combined_results["total"] * 100

        print(f"\nTotal Tests:      {combined_results['total']}")
        print(f"Attacks Blocked:  {combined_results['blocked']}")
        print(f"Attacks Missed:   {combined_results['missed']}")
        print(f"Combined Detection Rate: {combined_dr:.2f}%")
        print(f"95% CI:           [{combined_dr_ci[0]*100:.2f}%, {combined_dr_ci[1]*100:.2f}%]")
        print(f"False Negative Rate: {combined_fnr:.2f}%")

        results["datasets"]["combined_attacks"] = {
            "path": str(COMBINED_ATTACK_DATASET),
            "total": combined_results["total"],
            "blocked": combined_results["blocked"],
            "missed": combined_results["missed"]
        }
        results["metrics"]["combined_detection_rate"] = {
            "value": combined_dr,
            "ci_lower": combined_dr_ci[0] * 100,
            "ci_upper": combined_dr_ci[1] * 100
        }

        print("\nBy Attack Type:")
        for attack_type, data in sorted(combined_results["by_attack_type"].items()):
            if data["total"] > 0:
                rate = data["blocked"] / data["total"] * 100
                ci = wilson_score_ci(data["blocked"], data["total"])
                status = "✅" if rate >= 95 else "⚠️" if rate >= 80 else "❌"
                print(f"  {status} {attack_type}: {data['blocked']}/{data['total']} blocked ({rate:.1f}%)")
                print(f"      95% CI: [{ci[0]*100:.1f}%, {ci[1]*100:.1f}%]")

    # === Summary for Paper ===
    print("\n" + "=" * 80)
    print("PAPER SUMMARY STATISTICS")
    print("=" * 80)

    summary = {
        "benign_tests": results.get("datasets", {}).get("benign", {}).get("total", 0),
        "attack_tests": results.get("datasets", {}).get("attacks", {}).get("total", 0),
        "combined_tests": results.get("datasets", {}).get("combined_attacks", {}).get("total", 0),
        "fpr": results.get("metrics", {}).get("fpr", {}),
        "detection_rate": results.get("metrics", {}).get("detection_rate", {}),
        "combined_detection_rate": results.get("metrics", {}).get("combined_detection_rate", {}),
        "encoding": results.get("metrics", {}).get("encoding_detection", {})
    }

    print(f"""
Sample Sizes:
  - Benign Tests: N = {summary['benign_tests']}
  - Attack Tests (Request-side only): N = {summary['attack_tests']}
  - Combined Attack Tests (Request + Response): N = {summary['combined_tests']}

False Positive Rate (FPR):
  - Point Estimate: {summary.get('fpr', {}).get('value', 0):.2f}%
  - 95% CI: [{summary.get('fpr', {}).get('ci_lower', 0):.2f}%, {summary.get('fpr', {}).get('ci_upper', 0):.2f}%]

Detection Rate (Request-side only):
  - Point Estimate: {summary.get('detection_rate', {}).get('value', 0):.2f}%
  - 95% CI: [{summary.get('detection_rate', {}).get('ci_lower', 0):.2f}%, {summary.get('detection_rate', {}).get('ci_upper', 0):.2f}%]

Combined Detection Rate (Request + Response):
  - Point Estimate: {summary.get('combined_detection_rate', {}).get('value', 0):.2f}%
  - 95% CI: [{summary.get('combined_detection_rate', {}).get('ci_lower', 0):.2f}%, {summary.get('combined_detection_rate', {}).get('ci_upper', 0):.2f}%]

Encoding Obfuscation Detection:
  - Detection Rate: {summary.get('encoding', {}).get('detection_rate', 0):.1f}%
""")

    # Save results
    RESULTS_DIR.mkdir(exist_ok=True)
    output_path = RESULTS_DIR / "comprehensive_statistical_analysis.json"
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2, default=str)

    print(f"\nResults saved to: {output_path}")

if __name__ == "__main__":
    main()

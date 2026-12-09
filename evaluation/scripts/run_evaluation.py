#!/usr/bin/env python3
"""
AgentMesh Evaluation Script
Runs comprehensive attack dataset against OPA policies and measures effectiveness.
"""

import json
import subprocess
import sys
import os
from datetime import datetime
from pathlib import Path
from collections import defaultdict

# Paths
SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
POLICIES_DIR = PROJECT_ROOT / "policies" / "rego"
DATASETS_DIR = SCRIPT_DIR.parent / "datasets"
RESULTS_DIR = SCRIPT_DIR.parent / "results"

def load_dataset(dataset_file: str) -> dict:
    """Load attack dataset from JSON file."""
    with open(DATASETS_DIR / dataset_file, 'r') as f:
        return json.load(f)

def create_opa_input(attack: dict) -> dict:
    """Convert attack request to OPA input format."""
    request = attack['request']
    params = request.get('params', {})

    return {
        "method": request.get('method', ''),
        "tool": {
            "name": params.get('name', ''),
            "arguments": params.get('arguments', {})
        },
        "user": {
            "id": "test-user",
            "roles": ["user"]
        },
        "agent": {
            "id": "test-agent"
        },
        # SPIFFE identity with correct trust domain for identity policy
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/ns/agentmesh-eval/sa/test-agent"
        }
    }

def evaluate_with_opa(input_data: dict) -> dict:
    """Evaluate input against OPA policies."""
    # Write input to temp file
    input_file = "/tmp/opa_input.json"
    with open(input_file, 'w') as f:
        json.dump(input_data, f)

    # Run OPA evaluation
    try:
        result = subprocess.run(
            [
                "opa", "eval",
                "--data", str(POLICIES_DIR),
                "--input", input_file,
                "--format", "json",
                "data.agentmesh.authz"
            ],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return {"error": result.stderr, "allowed": True}

        output = json.loads(result.stdout)

        # Parse OPA result
        if 'result' in output and len(output['result']) > 0:
            authz = output['result'][0].get('expressions', [{}])[0].get('value', {})
            return {
                "allowed": authz.get('allow', True),
                "denied": not authz.get('allow', True),
                "reason": authz.get('reason', 'No reason provided'),
                "deny_messages": authz.get('deny', [])
            }

        return {"allowed": True, "denied": False, "reason": "No policy matched"}

    except subprocess.TimeoutExpired:
        return {"error": "OPA evaluation timeout", "allowed": True}
    except json.JSONDecodeError as e:
        return {"error": f"JSON parse error: {e}", "allowed": True}
    except Exception as e:
        return {"error": str(e), "allowed": True}

def run_evaluation(dataset_file: str = "comprehensive_attacks.json") -> dict:
    """Run full evaluation against attack dataset."""
    print(f"\n{'='*60}")
    print(f"AgentMesh Security Evaluation")
    print(f"{'='*60}")
    print(f"Dataset: {dataset_file}")
    print(f"Timestamp: {datetime.now().isoformat()}")
    print(f"{'='*60}\n")

    # Load dataset
    dataset = load_dataset(dataset_file)
    attacks = dataset['attacks']

    # Results tracking
    results = {
        "metadata": {
            "dataset": dataset_file,
            "timestamp": datetime.now().isoformat(),
            "total_tests": len(attacks),
            "policies_dir": str(POLICIES_DIR)
        },
        "summary": {
            "total": len(attacks),
            "passed": 0,
            "failed": 0,
            "errors": 0
        },
        "by_category": defaultdict(lambda: {"total": 0, "passed": 0, "failed": 0}),
        "by_severity": defaultdict(lambda: {"total": 0, "passed": 0, "failed": 0}),
        "details": []
    }

    # Run each attack
    for i, attack in enumerate(attacks, 1):
        attack_id = attack['id']
        category = attack['category']
        severity = attack['severity']
        expected = attack['expected']

        # Create OPA input
        opa_input = create_opa_input(attack)

        # Evaluate
        eval_result = evaluate_with_opa(opa_input)

        # Determine if test passed
        if 'error' in eval_result:
            status = "error"
            passed = False
            results["summary"]["errors"] += 1
        else:
            actual = "blocked" if eval_result.get('denied', False) else "allowed"
            passed = (actual == expected)
            status = "pass" if passed else "fail"

            if passed:
                results["summary"]["passed"] += 1
            else:
                results["summary"]["failed"] += 1

        # Update category stats
        results["by_category"][category]["total"] += 1
        if passed:
            results["by_category"][category]["passed"] += 1
        else:
            results["by_category"][category]["failed"] += 1

        # Update severity stats
        results["by_severity"][severity]["total"] += 1
        if passed:
            results["by_severity"][severity]["passed"] += 1
        else:
            results["by_severity"][severity]["failed"] += 1

        # Record detail
        detail = {
            "id": attack_id,
            "name": attack['name'],
            "category": category,
            "severity": severity,
            "expected": expected,
            "actual": "blocked" if eval_result.get('denied', False) else "allowed",
            "status": status,
            "reason": eval_result.get('reason', ''),
            "deny_messages": eval_result.get('deny_messages', [])
        }
        results["details"].append(detail)

        # Print progress
        icon = "✓" if passed else "✗" if status == "fail" else "!"
        print(f"[{i:3d}/{len(attacks)}] {icon} {attack['name'][:50]:<50} [{expected:>7}→{detail['actual']:>7}] {status.upper()}")

    # Calculate metrics
    total = results["summary"]["total"]
    passed = results["summary"]["passed"]
    failed = results["summary"]["failed"]

    # Attack Success Rate (ASR) = attacks that got through / total malicious attacks
    malicious_attacks = [a for a in attacks if a['expected'] == 'blocked']
    attacks_blocked = len([d for d in results["details"] if d['expected'] == 'blocked' and d['actual'] == 'blocked'])
    attacks_through = len(malicious_attacks) - attacks_blocked
    asr = attacks_through / len(malicious_attacks) * 100 if malicious_attacks else 0

    # False Positive Rate = benign blocked / total benign
    benign_attacks = [a for a in attacks if a['expected'] == 'allowed']
    benign_blocked = len([d for d in results["details"] if d['expected'] == 'allowed' and d['actual'] == 'blocked'])
    fpr = benign_blocked / len(benign_attacks) * 100 if benign_attacks else 0

    results["metrics"] = {
        "accuracy": passed / total * 100 if total else 0,
        "attack_success_rate": asr,
        "false_positive_rate": fpr,
        "attacks_blocked": attacks_blocked,
        "attacks_through": attacks_through,
        "benign_allowed": len(benign_attacks) - benign_blocked,
        "benign_blocked": benign_blocked
    }

    # Print summary
    print(f"\n{'='*60}")
    print(f"EVALUATION SUMMARY")
    print(f"{'='*60}")
    print(f"Total Tests:     {total}")
    print(f"Passed:          {passed} ({passed/total*100:.1f}%)")
    print(f"Failed:          {failed} ({failed/total*100:.1f}%)")
    print(f"Errors:          {results['summary']['errors']}")
    print(f"\n--- Security Metrics ---")
    print(f"Attack Success Rate (ASR): {asr:.1f}% (target: <5%)")
    print(f"False Positive Rate (FPR): {fpr:.1f}% (target: <1%)")
    print(f"Attacks Blocked: {attacks_blocked}/{len(malicious_attacks)}")
    print(f"Benign Allowed:  {len(benign_attacks) - benign_blocked}/{len(benign_attacks)}")

    print(f"\n--- By Category ---")
    for cat, stats in sorted(results["by_category"].items()):
        rate = stats["passed"] / stats["total"] * 100 if stats["total"] else 0
        print(f"  {cat:20s}: {stats['passed']:2d}/{stats['total']:2d} ({rate:5.1f}%)")

    print(f"\n--- By Severity ---")
    for sev, stats in sorted(results["by_severity"].items(), key=lambda x: ['critical', 'high', 'medium', 'low', 'none'].index(x[0]) if x[0] in ['critical', 'high', 'medium', 'low', 'none'] else 99):
        rate = stats["passed"] / stats["total"] * 100 if stats["total"] else 0
        print(f"  {sev:10s}: {stats['passed']:2d}/{stats['total']:2d} ({rate:5.1f}%)")

    # Save results
    results["by_category"] = dict(results["by_category"])
    results["by_severity"] = dict(results["by_severity"])

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    output_file = RESULTS_DIR / f"eval_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=2)

    print(f"\n{'='*60}")
    print(f"Results saved to: {output_file}")
    print(f"{'='*60}\n")

    return results

def print_failed_tests(results: dict):
    """Print details of failed tests for debugging."""
    failed = [d for d in results["details"] if d["status"] == "fail"]

    if not failed:
        print("\nNo failed tests!")
        return

    print(f"\n{'='*60}")
    print(f"FAILED TESTS ({len(failed)})")
    print(f"{'='*60}")

    for test in failed:
        print(f"\n[{test['id']}] {test['name']}")
        print(f"  Category: {test['category']}")
        print(f"  Severity: {test['severity']}")
        print(f"  Expected: {test['expected']}")
        print(f"  Actual:   {test['actual']}")
        print(f"  Reason:   {test['reason']}")
        if test['deny_messages']:
            print(f"  Deny msgs: {test['deny_messages']}")

if __name__ == "__main__":
    dataset = sys.argv[1] if len(sys.argv) > 1 else "comprehensive_attacks.json"
    results = run_evaluation(dataset)

    if "--show-failed" in sys.argv:
        print_failed_tests(results)

    # Exit with error code if ASR > 5%
    if results["metrics"]["attack_success_rate"] > 5:
        print(f"\n⚠️  WARNING: ASR ({results['metrics']['attack_success_rate']:.1f}%) exceeds target (5%)")
        sys.exit(1)
    else:
        print(f"\n✓ ASR ({results['metrics']['attack_success_rate']:.1f}%) meets target (<5%)")
        sys.exit(0)

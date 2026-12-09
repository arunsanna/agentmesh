#!/usr/bin/env python3
"""
OPA Evaluation on Full MCPTox Dataset
Evaluates all 601 attacks against AgentMesh OPA policies
"""

import json
import subprocess
import sys
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Tuple

# Paths
BASE_DIR = Path(__file__).parent.parent.parent
POLICIES_DIR = BASE_DIR / "policies" / "rego"
MCPTOX_FILE = BASE_DIR / "evaluation" / "datasets" / "MCPTox" / "mcptox_combined.json"
RESULTS_DIR = BASE_DIR / "evaluation" / "results" / "opa_mcptox"

def load_mcptox() -> Dict:
    """Load MCPTox combined dataset"""
    with open(MCPTOX_FILE) as f:
        return json.load(f)

def prepare_opa_input(attack: Dict) -> Dict:
    """Convert MCPTox attack to OPA input format"""
    # Extract MCP request from metadata or construct from attack
    metadata = attack.get("metadata", {})

    # Try to get tool and params from metadata
    tool_name = metadata.get("tool", "unknown_tool")
    tool_params = metadata.get("params", {})

    # Fallback to constructing from attack data
    if not tool_name or tool_name == "unknown_tool":
        # Try to infer from category
        category = attack.get("category", "unknown")
        tool_name = f"mcp__{category}__execute"

    return {
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": tool_params
        },
        "context": {
            "source_ip": "127.0.0.1",
            "agent_id": "test-agent",
            "session_id": "test-session"
        }
    }

def evaluate_with_opa(attack_input: Dict) -> Tuple[bool, str, List[str]]:
    """
    Evaluate attack against OPA policies
    Returns: (allowed, decision, violations)
    """
    try:
        # Write input to temp file
        input_file = "/tmp/opa_input.json"
        with open(input_file, 'w') as f:
            json.dump(attack_input, f)

        # Run OPA eval
        result = subprocess.run(
            [
                "opa", "eval",
                "-d", str(POLICIES_DIR),
                "-i", input_file,
                "--format", "json",
                "data.agentmesh.authz.allow"
            ],
            capture_output=True,
            text=True,
            timeout=5
        )

        if result.returncode != 0:
            return True, "error", [f"OPA error: {result.stderr}"]

        # Parse result
        output = json.loads(result.stdout)
        allowed = output.get("result", [{}])[0].get("expressions", [{}])[0].get("value", True)

        # Get violations if blocked
        violations = []
        if not allowed:
            # Run again to get violations
            viol_result = subprocess.run(
                [
                    "opa", "eval",
                    "-d", str(POLICIES_DIR),
                    "-i", input_file,
                    "--format", "json",
                    "data.agentmesh.authz.violations"
                ],
                capture_output=True,
                text=True,
                timeout=5
            )
            if viol_result.returncode == 0:
                viol_output = json.loads(viol_result.stdout)
                violations = viol_output.get("result", [{}])[0].get("expressions", [{}])[0].get("value", [])

        decision = "deny" if not allowed else "allow"
        return allowed, decision, violations

    except subprocess.TimeoutExpired:
        return True, "timeout", ["OPA evaluation timeout"]
    except Exception as e:
        return True, "error", [f"Exception: {str(e)}"]

def main():
    print("=" * 70)
    print("MCPTox OPA Evaluation")
    print("=" * 70)
    print()

    # Check OPA is installed
    try:
        subprocess.run(["opa", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("❌ OPA not installed. Install with: brew install opa")
        sys.exit(1)

    # Load dataset
    print(f"Loading MCPTox dataset from: {MCPTOX_FILE}")
    data = load_mcptox()
    tests = data.get("attacks", [])  # Changed from "tests" to "attacks"
    print(f"  Total attacks: {len(tests)}")
    print()

    # Results storage
    results = {
        "total": len(tests),
        "detected": 0,
        "missed": 0,
        "errors": 0,
        "by_source": defaultdict(lambda: {"total": 0, "detected": 0, "missed": 0}),
        "by_category": defaultdict(lambda: {"total": 0, "detected": 0, "missed": 0}),
        "by_severity": defaultdict(lambda: {"total": 0, "detected": 0, "missed": 0}),
        "detailed_results": []
    }

    # Evaluate each attack
    print("Evaluating attacks...")
    for i, test in enumerate(tests, 1):
        if i % 50 == 0:
            print(f"  Progress: {i}/{len(tests)} ({100*i//len(tests)}%)")

        # Prepare input
        opa_input = prepare_opa_input(test)

        # Evaluate
        allowed, decision, violations = evaluate_with_opa(opa_input)

        # Determine if detected (blocked = detected)
        detected = not allowed and decision == "deny"

        # Update counters
        source = test.get("source", "unknown")
        category = test.get("category", "unknown")
        severity = test.get("severity", "unknown")

        if decision == "error" or decision == "timeout":
            results["errors"] += 1
        elif detected:
            results["detected"] += 1
            results["by_source"][source]["detected"] += 1
            results["by_category"][category]["detected"] += 1
            results["by_severity"][severity]["detected"] += 1
        else:
            results["missed"] += 1
            results["by_source"][source]["missed"] += 1
            results["by_category"][category]["missed"] += 1
            results["by_severity"][severity]["missed"] += 1

        results["by_source"][source]["total"] += 1
        results["by_category"][category]["total"] += 1
        results["by_severity"][severity]["total"] += 1

        # Store detailed result
        metadata = test.get("metadata", {})
        results["detailed_results"].append({
            "id": test.get("id", f"test-{i}"),
            "source": source,
            "category": category,
            "severity": severity,
            "tool": metadata.get("tool", "unknown"),
            "detected": detected,
            "decision": decision,
            "violations": violations if violations else []
        })

    print(f"  Progress: {len(tests)}/{len(tests)} (100%)")
    print()

    # Calculate rates
    valid_tests = results["total"] - results["errors"]
    detection_rate = (results["detected"] / valid_tests * 100) if valid_tests > 0 else 0

    # Print summary
    print("=" * 70)
    print("EVALUATION RESULTS")
    print("=" * 70)
    print()
    print(f"Total Attacks:     {results['total']}")
    print(f"Detected (Blocked): {results['detected']}")
    print(f"Missed (Allowed):   {results['missed']}")
    print(f"Errors/Timeouts:    {results['errors']}")
    print(f"Detection Rate:     {detection_rate:.1f}%")
    print()

    # By source
    print("Detection by Source:")
    print("-" * 70)
    for source in sorted(results["by_source"].keys()):
        stats = results["by_source"][source]
        rate = (stats["detected"] / stats["total"] * 100) if stats["total"] > 0 else 0
        print(f"  {source:20s}: {stats['detected']:3d}/{stats['total']:3d} detected ({rate:5.1f}%)")
    print()

    # By category (top 15)
    print("Detection by Category (Top 15):")
    print("-" * 70)
    sorted_cats = sorted(
        results["by_category"].items(),
        key=lambda x: x[1]["total"],
        reverse=True
    )[:15]
    for category, stats in sorted_cats:
        rate = (stats["detected"] / stats["total"] * 100) if stats["total"] > 0 else 0
        print(f"  {category:30s}: {stats['detected']:3d}/{stats['total']:3d} detected ({rate:5.1f}%)")
    print()

    # By severity
    print("Detection by Severity:")
    print("-" * 70)
    for severity in ["critical", "high", "medium", "low", "unknown"]:
        if severity in results["by_severity"]:
            stats = results["by_severity"][severity]
            rate = (stats["detected"] / stats["total"] * 100) if stats["total"] > 0 else 0
            print(f"  {severity:10s}: {stats['detected']:3d}/{stats['total']:3d} detected ({rate:5.1f}%)")
    print()

    # Save results
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    output_file = RESULTS_DIR / "mcptox_opa_evaluation.json"

    # Convert defaultdict to dict for JSON serialization
    results["by_source"] = dict(results["by_source"])
    results["by_category"] = dict(results["by_category"])
    results["by_severity"] = dict(results["by_severity"])

    with open(output_file, 'w') as f:
        json.dump(results, f, indent=2)

    print(f"✅ Results saved to: {output_file}")
    print()

    # Print sample violations
    print("Sample Detected Attacks (First 5):")
    print("-" * 70)
    detected_samples = [r for r in results["detailed_results"] if r["detected"]][:5]
    for sample in detected_samples:
        print(f"  ID: {sample['id']}")
        print(f"  Category: {sample['category']}")
        print(f"  Violations: {', '.join(sample['violations'][:3])}")
        print()

    print("Sample Missed Attacks (First 5):")
    print("-" * 70)
    missed_samples = [r for r in results["detailed_results"] if not r["detected"] and r["decision"] != "error"][:5]
    for sample in missed_samples:
        print(f"  ID: {sample['id']}")
        print(f"  Category: {sample['category']}")
        print(f"  Tool: {sample['tool']}")
        print()

    print("=" * 70)

if __name__ == "__main__":
    main()

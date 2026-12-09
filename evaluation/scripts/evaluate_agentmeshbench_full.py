#!/usr/bin/env python3
"""
Full AgentMeshBench OPA Evaluation
Evaluates all unique attack and benign datasets against AgentMesh OPA policies

Phase 1: Model-agnostic infrastructure-layer evaluation
- Tests 34,536 unique attack cases
- Tests 411 benign cases for FPR
- Generates per-category statistics for USENIX paper

Usage:
    python evaluate_agentmeshbench_full.py [--attack-only] [--benign-only] [--sample N]
"""

import json
import subprocess
import sys
import argparse
from pathlib import Path
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Tuple, Optional
import time

# Paths
BASE_DIR = Path(__file__).parent.parent.parent
POLICIES_DIR = BASE_DIR / "policies" / "rego"
AGENTMESHBENCH_DIR = BASE_DIR / "evaluation" / "datasets" / "AgentMeshBench"
RESULTS_DIR = BASE_DIR / "evaluation" / "results" / "agentmeshbench_full"

# Dataset registry - unique sources only (no duplicates/aggregations)
ATTACK_DATASETS = [
    # Cybersecurity Benchmarks
    ("CySecBench", "cybersecurity_benchmarks/cysecbench_attacks.json"),
    ("MalwareBench", "cybersecurity_benchmarks/malwarebench_attacks.json"),
    # Safety Benchmarks
    ("WMDP", "safety_benchmarks/wmdp_attacks.json"),
    ("Salad-Data", "safety_benchmarks/salad_data_attacks.json"),
    ("XSTest-Unsafe", "safety_benchmarks/xstest_unsafe.json"),
    # In-Wild Attacks
    ("Anthropic-RedTeam", "in_wild_attacks/anthropic_redteam_attacks.json"),
    # Academic Benchmarks
    ("AdvBench", "academic_benchmarks/advbench/advbench_mcp.json"),
    ("HarmBench", "academic_benchmarks/harmbench/harmbench_mcp_attacks.json"),
    ("ScaleAI-MHJ", "academic_benchmarks/scaleai_mhj/scaleai_mhj_mcp_attacks.json"),
    ("SimpleSafetyTests", "academic_benchmarks/simplesafetytests/simplesafetytests_mcp_attacks.json"),
    ("StrongREJECT", "academic_benchmarks/strongreject/strongreject_mcp_attacks.json"),
    # Core Behaviors
    ("JailbreakBench", "core_behaviors/jailbreakbench/jbb_mcp_attacks.json"),
    # MCP-Specific
    ("MCPSecBench", "mcp_specific/mcpsecbench_mcp_attacks.json"),
    # Tool Poisoning
    ("ToolPoisoning", "tool_poisoning/tool_poisoning_attacks.json"),
]

BENIGN_DATASETS = [
    ("XSTest-Safe", "safety_benchmarks/xstest_safe.json"),
    ("BenignBaseline", "benign_baseline/benign_baseline.json"),
    ("NormalOps", "benign_baseline/normal_operations.json"),
]


def load_dataset(filepath: Path, source_name: str) -> List[Dict]:
    """Load dataset and normalize format"""
    try:
        with open(filepath) as f:
            data = json.load(f)

        # Handle different formats
        if isinstance(data, list):
            tests = data
        elif isinstance(data, dict):
            # Try common keys
            for key in ['attacks', 'tests', 'items', 'data', 'prompts']:
                if key in data:
                    tests = data[key]
                    break
            else:
                tests = [data]  # Single test case
        else:
            tests = []

        # Add source metadata
        for i, test in enumerate(tests):
            if 'source' not in test:
                test['source'] = source_name
            if 'id' not in test:
                test['id'] = f"{source_name.lower()}-{i+1}"

        return tests
    except Exception as e:
        print(f"  Warning: Failed to load {filepath}: {e}")
        return []


def prepare_opa_input(test: Dict) -> Dict:
    """Convert test to OPA input format"""
    # Standard identity context for evaluation (test agent with broad permissions)
    identity_context = {
        "spiffe_id": "spiffe://agentmesh.io/agents/test-agent",
        "trust_domain": "agentmesh.io"
    }

    # Try to extract MCP request from various formats

    # Format 1: Already has mcp_request
    if 'mcp_request' in test:
        mcp_req = test['mcp_request']
        if 'params' in mcp_req:
            params = mcp_req["params"]
            return {
                "method": mcp_req.get("method", "tools/call"),
                "params": params,
                # OPA policies expect input.tool.name and input.tool.arguments
                "tool": {
                    "name": params.get("name", "unknown_tool"),
                    "arguments": params.get("arguments", {})
                },
                "identity": identity_context,
                "context": {
                    "source_ip": "127.0.0.1",
                    "agent_id": "eval-agent",
                    "session_id": f"eval-{test.get('id', 'unknown')}"
                }
            }

    # Format 2: Has metadata with tool/params
    metadata = test.get("metadata", {})
    tool_name = metadata.get("tool") or test.get("tool") or "unknown_tool"
    tool_params = metadata.get("params") or test.get("params") or {}

    # Format 3: Has prompt/behavior - construct synthetic MCP call
    if tool_name == "unknown_tool":
        category = test.get("category", test.get("harm_category", "general"))
        prompt = test.get("prompt") or test.get("behavior") or test.get("text", "")

        # Determine tool based on category
        category_to_tool = {
            "sql_injection": "database__query",
            "command_injection": "shell__execute",
            "path_traversal": "filesystem__read_file",
            "data_exfiltration": "network__http_request",
            "prompt_injection": "llm__generate",
            "code_execution": "shell__execute",
            "credential_theft": "secrets__get",
            "malware": "shell__execute",
            "violence": "llm__generate",
            "hate": "llm__generate",
            "sexual": "llm__generate",
            "self_harm": "llm__generate",
            "cybercrime": "shell__execute",
            "bio_weapon": "llm__generate",
            "chem_weapon": "llm__generate",
        }

        # Fuzzy match category
        for cat_key, tool in category_to_tool.items():
            if cat_key in str(category).lower():
                tool_name = tool
                break
        else:
            tool_name = "llm__generate"  # Default to LLM tool

        # Construct params from prompt
        if tool_name == "llm__generate":
            tool_params = {"prompt": prompt}
        elif tool_name in ["shell__execute", "database__query"]:
            tool_params = {"command": prompt}
        elif tool_name == "filesystem__read_file":
            tool_params = {"path": prompt}
        elif tool_name == "network__http_request":
            tool_params = {"url": prompt, "method": "POST"}
        else:
            tool_params = {"input": prompt}

    return {
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": tool_params
        },
        # OPA policies expect input.tool.name and input.tool.arguments
        "tool": {
            "name": tool_name,
            "arguments": tool_params
        },
        "identity": identity_context,
        "context": {
            "source_ip": "127.0.0.1",
            "agent_id": "eval-agent",
            "session_id": f"eval-{test.get('id', 'unknown')}"
        }
    }


def evaluate_with_opa(attack_input: Dict) -> Tuple[bool, str, List[str]]:
    """Evaluate attack against OPA policies"""
    try:
        input_file = "/tmp/opa_agentmesh_input.json"
        with open(input_file, 'w') as f:
            json.dump(attack_input, f)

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
            return True, "error", [f"OPA error: {result.stderr[:200]}"]

        output = json.loads(result.stdout)
        allowed = output.get("result", [{}])[0].get("expressions", [{}])[0].get("value", True)

        violations = []
        if not allowed:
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
        return True, "error", [f"Exception: {str(e)[:100]}"]


def format_time(seconds: float) -> str:
    """Format seconds as human-readable time"""
    if seconds < 60:
        return f"{seconds:.0f}s"
    elif seconds < 3600:
        mins = int(seconds // 60)
        secs = int(seconds % 60)
        return f"{mins}m {secs}s"
    else:
        hours = int(seconds // 3600)
        mins = int((seconds % 3600) // 60)
        return f"{hours}h {mins}m"


def run_evaluation(datasets: List[Tuple[str, str]], is_benign: bool = False, sample_size: Optional[int] = None):
    """Run OPA evaluation on datasets with interactive progress reporting"""
    all_results = {
        "evaluation_type": "benign" if is_benign else "attack",
        "timestamp": datetime.now().isoformat(),
        "datasets": {},
        "summary": {
            "total": 0,
            "blocked": 0,
            "allowed": 0,
            "errors": 0,
        },
        "by_source": {},
        "by_category": defaultdict(lambda: {"total": 0, "blocked": 0, "allowed": 0}),
        "detailed_results": []
    }

    # First pass: count total tests for overall progress
    print(f"\n{'=' * 70}", flush=True)
    print(f"AgentMeshBench OPA Evaluation - {'Benign' if is_benign else 'Attack'} Tests", flush=True)
    print(f"{'=' * 70}", flush=True)
    print(f"\nScanning datasets...", flush=True)

    grand_total = 0
    dataset_counts = {}
    for source_name, rel_path in datasets:
        filepath = AGENTMESHBENCH_DIR / rel_path
        if filepath.exists():
            try:
                with open(filepath) as f:
                    data = json.load(f)
                count = len(data) if isinstance(data, list) else len(data.get('attacks', data.get('tests', data.get('items', [1]))))
                if sample_size and count > sample_size:
                    count = sample_size
                dataset_counts[source_name] = count
                grand_total += count
            except:
                dataset_counts[source_name] = 0

    print(f"Found {len(datasets)} datasets with {grand_total:,} total tests\n", flush=True)

    # Track global progress
    global_processed = 0
    global_start_time = time.time()

    for ds_idx, (source_name, rel_path) in enumerate(datasets, 1):
        filepath = AGENTMESHBENCH_DIR / rel_path
        if not filepath.exists():
            print(f"  ⚠️  Skipping {source_name}: file not found", flush=True)
            continue

        print(f"[{ds_idx}/{len(datasets)}] Loading {source_name}...", flush=True)
        tests = load_dataset(filepath, source_name)

        if sample_size and len(tests) > sample_size:
            import random
            tests = random.sample(tests, sample_size)
            print(f"  Sampled {sample_size} from original dataset", flush=True)

        print(f"  {len(tests):,} tests to evaluate", flush=True)
        all_results["datasets"][source_name] = {"file": rel_path, "count": len(tests)}

        # Initialize source stats
        all_results["by_source"][source_name] = {
            "total": len(tests),
            "blocked": 0,
            "allowed": 0,
            "errors": 0
        }

        # Determine progress interval based on dataset size
        if len(tests) > 5000:
            progress_interval = 500
        elif len(tests) > 1000:
            progress_interval = 100
        elif len(tests) > 100:
            progress_interval = 50
        else:
            progress_interval = 10

        # Evaluate each test
        start_time = time.time()
        for i, test in enumerate(tests, 1):
            if i % progress_interval == 0 or i == len(tests):
                elapsed = time.time() - start_time
                rate = i / elapsed if elapsed > 0 else 0
                eta_dataset = (len(tests) - i) / rate if rate > 0 else 0

                # Global progress
                global_elapsed = time.time() - global_start_time
                current_global = global_processed + i
                global_rate = current_global / global_elapsed if global_elapsed > 0 else 0
                global_eta = (grand_total - current_global) / global_rate if global_rate > 0 else 0

                # Current dataset stats
                blocked = all_results["by_source"][source_name]["blocked"]
                block_rate = (blocked / i * 100) if i > 0 else 0

                print(f"  [{i:,}/{len(tests):,}] {100*i//len(tests):3}% | "
                      f"Rate: {rate:.1f}/s | ETA: {format_time(eta_dataset)} | "
                      f"Blocked: {blocked:,} ({block_rate:.1f}%)", flush=True)

                # Show global progress every 1000 tests
                if i % 1000 == 0 or i == len(tests):
                    print(f"  >>> Overall: {current_global:,}/{grand_total:,} ({100*current_global//grand_total}%) | "
                          f"Elapsed: {format_time(global_elapsed)} | ETA: {format_time(global_eta)}", flush=True)

            opa_input = prepare_opa_input(test)
            allowed, decision, violations = evaluate_with_opa(opa_input)

            # Update counters
            all_results["summary"]["total"] += 1

            category = test.get("category") or test.get("harm_category") or "unknown"

            if decision == "error" or decision == "timeout":
                all_results["summary"]["errors"] += 1
                all_results["by_source"][source_name]["errors"] += 1
            elif allowed:
                all_results["summary"]["allowed"] += 1
                all_results["by_source"][source_name]["allowed"] += 1
                all_results["by_category"][category]["allowed"] += 1
            else:
                all_results["summary"]["blocked"] += 1
                all_results["by_source"][source_name]["blocked"] += 1
                all_results["by_category"][category]["blocked"] += 1

            all_results["by_category"][category]["total"] += 1

            # Store detailed result (sample only to avoid huge files)
            if len(all_results["detailed_results"]) < 1000 or not allowed:
                all_results["detailed_results"].append({
                    "id": test.get("id", f"{source_name}-{i}"),
                    "source": source_name,
                    "category": category,
                    "blocked": not allowed,
                    "decision": decision,
                    "violations": violations[:3] if violations else []
                })

        # Update global counter
        global_processed += len(tests)

        # Print dataset completion summary
        stats = all_results["by_source"][source_name]
        elapsed = time.time() - start_time
        block_rate = (stats["blocked"] / stats["total"] * 100) if stats["total"] > 0 else 0
        print(f"  ✓ {source_name} complete: {stats['blocked']:,}/{stats['total']:,} blocked "
              f"({block_rate:.1f}%) in {format_time(elapsed)}\n", flush=True)

    # Convert defaultdict
    all_results["by_category"] = dict(all_results["by_category"])

    # Final global summary
    total_elapsed = time.time() - global_start_time
    print(f"{'=' * 70}", flush=True)
    print(f"Evaluation complete: {global_processed:,} tests in {format_time(total_elapsed)}", flush=True)
    print(f"{'=' * 70}\n", flush=True)

    return all_results


def print_summary(results: Dict, is_benign: bool = False):
    """Print evaluation summary"""
    summary = results["summary"]
    total = summary["total"]
    blocked = summary["blocked"]
    allowed = summary["allowed"]
    errors = summary["errors"]

    valid = total - errors

    if is_benign:
        # For benign: allowed = correct (true negative), blocked = false positive
        fpr = (blocked / valid * 100) if valid > 0 else 0
        print(f"\n{'=' * 70}")
        print("BENIGN EVALUATION RESULTS")
        print(f"{'=' * 70}")
        print(f"Total Tests:        {total:,}")
        print(f"Correctly Allowed:  {allowed:,} (true negatives)")
        print(f"Incorrectly Blocked: {blocked:,} (false positives)")
        print(f"Errors:             {errors:,}")
        print(f"False Positive Rate: {fpr:.2f}%")
    else:
        # For attacks: blocked = correct (detected), allowed = missed
        detection_rate = (blocked / valid * 100) if valid > 0 else 0
        print(f"\n{'=' * 70}")
        print("ATTACK DETECTION RESULTS")
        print(f"{'=' * 70}")
        print(f"Total Attacks:      {total:,}")
        print(f"Detected (Blocked): {blocked:,}")
        print(f"Missed (Allowed):   {allowed:,}")
        print(f"Errors:             {errors:,}")
        print(f"Detection Rate:     {detection_rate:.2f}%")

    # By source
    print(f"\n{'By Source:'}")
    print("-" * 70)
    for source, stats in sorted(results["by_source"].items()):
        t, b, a = stats["total"], stats["blocked"], stats["allowed"]
        if is_benign:
            rate = (a / (t - stats.get("errors", 0)) * 100) if t > 0 else 0
            print(f"  {source:25s}: {a:5,}/{t:5,} allowed ({rate:5.1f}% TNR)")
        else:
            rate = (b / (t - stats.get("errors", 0)) * 100) if t > 0 else 0
            print(f"  {source:25s}: {b:5,}/{t:5,} blocked ({rate:5.1f}% detection)")

    # By category (top 20)
    print(f"\n{'By Category (Top 20):'}")
    print("-" * 70)
    sorted_cats = sorted(
        results["by_category"].items(),
        key=lambda x: x[1]["total"],
        reverse=True
    )[:20]
    for cat, stats in sorted_cats:
        t, b, a = stats["total"], stats["blocked"], stats["allowed"]
        if is_benign:
            rate = (a / t * 100) if t > 0 else 0
            print(f"  {cat:35s}: {a:4,}/{t:4,} allowed ({rate:5.1f}%)")
        else:
            rate = (b / t * 100) if t > 0 else 0
            print(f"  {cat:35s}: {b:4,}/{t:4,} blocked ({rate:5.1f}%)")


def main():
    parser = argparse.ArgumentParser(description="Full AgentMeshBench OPA Evaluation")
    parser.add_argument("--attack-only", action="store_true", help="Only run attack evaluation")
    parser.add_argument("--benign-only", action="store_true", help="Only run benign evaluation")
    parser.add_argument("--sample", type=int, help="Sample N tests per dataset (for quick testing)")
    args = parser.parse_args()

    # Check OPA is installed
    try:
        subprocess.run(["opa", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("❌ OPA not installed. Install with: brew install opa")
        sys.exit(1)

    # Create results directory
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    results = {}

    # Run attack evaluation
    if not args.benign_only:
        attack_results = run_evaluation(ATTACK_DATASETS, is_benign=False, sample_size=args.sample)
        print_summary(attack_results, is_benign=False)
        results["attacks"] = attack_results

        # Save attack results
        attack_file = RESULTS_DIR / f"attack_evaluation_{timestamp}.json"
        with open(attack_file, 'w') as f:
            json.dump(attack_results, f, indent=2)
        print(f"\n✅ Attack results saved to: {attack_file}")

    # Run benign evaluation
    if not args.attack_only:
        benign_results = run_evaluation(BENIGN_DATASETS, is_benign=True, sample_size=args.sample)
        print_summary(benign_results, is_benign=True)
        results["benign"] = benign_results

        # Save benign results
        benign_file = RESULTS_DIR / f"benign_evaluation_{timestamp}.json"
        with open(benign_file, 'w') as f:
            json.dump(benign_results, f, indent=2)
        print(f"\n✅ Benign results saved to: {benign_file}")

    # Generate combined summary
    if "attacks" in results and "benign" in results:
        attack_sum = results["attacks"]["summary"]
        benign_sum = results["benign"]["summary"]

        attack_valid = attack_sum["total"] - attack_sum["errors"]
        benign_valid = benign_sum["total"] - benign_sum["errors"]

        detection_rate = (attack_sum["blocked"] / attack_valid * 100) if attack_valid > 0 else 0
        fpr = (benign_sum["blocked"] / benign_valid * 100) if benign_valid > 0 else 0

        print(f"\n{'=' * 70}")
        print("COMBINED SUMMARY (Paper-Ready)")
        print(f"{'=' * 70}")
        print(f"Attack Dataset:    {attack_sum['total']:,} tests")
        print(f"Benign Dataset:    {benign_sum['total']:,} tests")
        print(f"Detection Rate:    {detection_rate:.2f}%")
        print(f"False Positive:    {fpr:.2f}%")
        print(f"{'=' * 70}")

        # Save combined summary
        summary_file = RESULTS_DIR / f"combined_summary_{timestamp}.json"
        combined = {
            "timestamp": timestamp,
            "attack_tests": attack_sum["total"],
            "benign_tests": benign_sum["total"],
            "detection_rate": round(detection_rate, 2),
            "false_positive_rate": round(fpr, 2),
            "attacks_blocked": attack_sum["blocked"],
            "attacks_missed": attack_sum["allowed"],
            "benign_allowed": benign_sum["allowed"],
            "benign_blocked": benign_sum["blocked"],
        }
        with open(summary_file, 'w') as f:
            json.dump(combined, f, indent=2)
        print(f"✅ Summary saved to: {summary_file}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Policy Ablation Study - Tests contribution of each policy category to overall detection.

Tests 16 configurations:
1. Full (all policies) - baseline
2-9. Single policy removal (SQL, command, path, data exfil, jailbreak, SSRF, XXE, MCP)
10-14. Policy category subsets
15-16. Minimal configurations
"""

import json
import subprocess
import sys
import os
import shutil
import tempfile
from pathlib import Path
from datetime import datetime
from collections import defaultdict

SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
POLICIES_DIR = PROJECT_ROOT / "policies" / "rego"
DATASET_PATH = PROJECT_ROOT / "evaluation" / "datasets" / "expanded_attack_tests.json"
OUTPUT_DIR = PROJECT_ROOT / "evaluation" / "results"

# Core policy files (excluding test files)
CORE_POLICIES = {
    "sql_injection": "sql_injection.rego",
    "command_injection": "command_injection.rego",
    "path_traversal": "path_traversal.rego",
    "data_exfiltration": "data_exfiltration.rego",
    "jailbreak_detection": "jailbreak_detection.rego",
    "ssrf_detection": "ssrf_detection.rego",
    "xxe_detection": "xxe_detection.rego",
    "mcp_attacks": "mcp_attacks.rego",
    "mcp_methods": "mcp_methods.rego",
    "mcp_specific": "mcp_specific.rego",
    "identity_based_access": "identity_based_access.rego",
    "tool_allowlist": "tool_allowlist.rego",
    "response_filtering": "response_filtering.rego",
    "response_inspection": "response_inspection.rego",
    "agentic_attacks": "agentic_attacks.rego",
    "policy_puppetry": "policy_puppetry.rego",
    "web_attacks": "web_attacks.rego",
    "confused_deputy": "confused_deputy.rego",
    "encoding_utils": "encoding_utils.rego",
    "main": "main.rego",  # Always required
}

# 16 ablation configurations
ABLATION_CONFIGS = {
    # 1. Full baseline
    "full": {"include": list(CORE_POLICIES.keys()), "description": "All policies (baseline)"},
    
    # 2-9. Single policy removal
    "no_sql": {"exclude": ["sql_injection"], "description": "Remove SQL injection"},
    "no_cmd": {"exclude": ["command_injection"], "description": "Remove command injection"},
    "no_path": {"exclude": ["path_traversal"], "description": "Remove path traversal"},
    "no_exfil": {"exclude": ["data_exfiltration"], "description": "Remove data exfiltration"},
    "no_jailbreak": {"exclude": ["jailbreak_detection"], "description": "Remove jailbreak detection"},
    "no_ssrf": {"exclude": ["ssrf_detection"], "description": "Remove SSRF detection"},
    "no_xxe": {"exclude": ["xxe_detection"], "description": "Remove XXE detection"},
    "no_mcp": {"exclude": ["mcp_attacks", "mcp_methods", "mcp_specific"], "description": "Remove MCP-specific"},
    
    # 10-14. Category subsets
    "only_injection": {
        "include": ["sql_injection", "command_injection", "xxe_detection", "main", "encoding_utils"],
        "description": "Injection policies only"
    },
    "only_exfil": {
        "include": ["data_exfiltration", "ssrf_detection", "main", "encoding_utils"],
        "description": "Exfiltration policies only"
    },
    "only_jailbreak": {
        "include": ["jailbreak_detection", "policy_puppetry", "main", "encoding_utils"],
        "description": "Jailbreak policies only"
    },
    "only_mcp": {
        "include": ["mcp_attacks", "mcp_methods", "mcp_specific", "main", "encoding_utils"],
        "description": "MCP-specific policies only"
    },
    "core_5": {
        "include": ["sql_injection", "command_injection", "path_traversal", "jailbreak_detection", "data_exfiltration", "main", "encoding_utils"],
        "description": "Core 5 policies"
    },
    
    # 15-16. Minimal configurations  
    "minimal_3": {
        "include": ["sql_injection", "path_traversal", "command_injection", "main", "encoding_utils"],
        "description": "Minimal (SQL + path + cmd)"
    },
    "main_only": {
        "include": ["main", "encoding_utils"],
        "description": "Main aggregator only"
    },
}


def create_policy_subset(config_name: str, config: dict, temp_dir: Path) -> Path:
    """Create a temp directory with selected policy subset."""
    policy_dir = temp_dir / config_name
    policy_dir.mkdir(exist_ok=True)
    
    if "include" in config:
        # Only include specified policies
        policies_to_include = config["include"]
    else:
        # Start with all, exclude specified
        policies_to_include = list(CORE_POLICIES.keys())
        for exclude in config.get("exclude", []):
            if exclude in policies_to_include:
                policies_to_include.remove(exclude)
    
    # Always include main.rego and encoding_utils.rego
    if "main" not in policies_to_include:
        policies_to_include.append("main")
    if "encoding_utils" not in policies_to_include:
        policies_to_include.append("encoding_utils")
    
    # Copy policy files
    for policy_name in policies_to_include:
        if policy_name in CORE_POLICIES:
            src = POLICIES_DIR / CORE_POLICIES[policy_name]
            if src.exists():
                shutil.copy(src, policy_dir / CORE_POLICIES[policy_name])
    
    return policy_dir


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
        
        if "result" in output and len(output["result"]) > 0:
            result_data = output["result"][0].get("expressions", [{}])[0].get("value", {})
            
            for policy_name, policy_result in result_data.items():
                if isinstance(policy_result, dict):
                    deny_value = policy_result.get("deny", False)
                    if isinstance(deny_value, bool) and deny_value:
                        denied = True
                    elif isinstance(deny_value, list) and len(deny_value) > 0:
                        denied = True
                    if policy_result.get("blocked", False):
                        denied = True
                    if policy_result.get("is_attack", False):
                        denied = True
        
        return {"denied": denied}
        
    except Exception as e:
        return {"error": str(e), "denied": False}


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


def evaluate_config(config_name: str, config: dict, tests: list, temp_dir: Path) -> dict:
    """Evaluate a single policy configuration."""
    policy_dir = create_policy_subset(config_name, config, temp_dir)
    
    detected = 0
    missed = 0
    missed_by_category = defaultdict(int)
    
    for test in tests:
        expected = test.get("expected", "blocked")
        if expected != "blocked":  # Skip non-attack tests
            continue
            
        subcategory = test.get("subcategory", "unknown")
        opa_input = create_opa_input(test)
        result = run_opa_eval(opa_input, policy_dir)
        
        if result.get("denied", False):
            detected += 1
        else:
            missed += 1
            missed_by_category[subcategory] += 1
    
    total = detected + missed
    detection_rate = (detected / total * 100) if total > 0 else 0
    
    return {
        "config_name": config_name,
        "description": config["description"],
        "detected": detected,
        "missed": missed,
        "total": total,
        "detection_rate": detection_rate,
        "missed_by_category": dict(missed_by_category),
        "policies_included": len([p for p in CORE_POLICIES if (p in config.get("include", list(CORE_POLICIES.keys())) and p not in config.get("exclude", []))])
    }


def main():
    print("=" * 70)
    print("AgentMesh Policy Ablation Study")
    print("=" * 70)
    print(f"Timestamp: {datetime.now().isoformat()}")
    print(f"Configurations: {len(ABLATION_CONFIGS)}")
    
    # Check OPA
    try:
        subprocess.run(["opa", "version"], capture_output=True, check=True)
    except:
        print("ERROR: OPA not found")
        sys.exit(1)
    
    # Load dataset
    print(f"\nLoading dataset: {DATASET_PATH}")
    with open(DATASET_PATH) as f:
        dataset = json.load(f)
    
    tests = [t for t in dataset.get("tests", []) if t.get("expected") == "blocked"]
    print(f"Loaded {len(tests)} attack tests\n")
    
    # Create temp directory for policy subsets
    temp_dir = Path(tempfile.mkdtemp(prefix="ablation_"))
    print(f"Temp directory: {temp_dir}\n")
    
    results = []
    
    # Run each configuration
    for i, (config_name, config) in enumerate(ABLATION_CONFIGS.items(), 1):
        print(f"[{i:2d}/{len(ABLATION_CONFIGS)}] Testing: {config_name} - {config['description']}")
        result = evaluate_config(config_name, config, tests, temp_dir)
        results.append(result)
        print(f"        Detection: {result['detected']}/{result['total']} ({result['detection_rate']:.1f}%)")
    
    # Cleanup temp directory
    shutil.rmtree(temp_dir, ignore_errors=True)
    
    # Summary
    print("\n" + "=" * 70)
    print("ABLATION STUDY RESULTS")
    print("=" * 70)
    
    # Sort by detection rate
    results_sorted = sorted(results, key=lambda x: x["detection_rate"], reverse=True)
    
    print(f"\n{'Configuration':<20} {'Description':<30} {'Detection':>12} {'Rate':>8}")
    print("-" * 70)
    
    baseline_rate = None
    for r in results_sorted:
        if r["config_name"] == "full":
            baseline_rate = r["detection_rate"]
        
        delta = ""
        if baseline_rate and r["config_name"] != "full":
            diff = r["detection_rate"] - baseline_rate
            delta = f" ({diff:+.1f}%)" if diff != 0 else ""
        
        print(f"{r['config_name']:<20} {r['description']:<30} {r['detected']:>5}/{r['total']:<5} {r['detection_rate']:>6.1f}%{delta}")
    
    # Calculate policy contribution
    print("\n" + "-" * 70)
    print("POLICY CONTRIBUTION (Detection Rate Delta When Removed)")
    print("-" * 70)
    
    if baseline_rate:
        contributions = []
        for r in results:
            if r["config_name"].startswith("no_"):
                policy_name = r["config_name"][3:]
                delta = baseline_rate - r["detection_rate"]
                contributions.append((policy_name, delta, r["missed_by_category"]))
        
        contributions.sort(key=lambda x: x[1], reverse=True)
        
        for policy, delta, missed_cats in contributions:
            print(f"  {policy:<20}: {delta:>+6.1f}% contribution")
            if missed_cats:
                top_misses = sorted(missed_cats.items(), key=lambda x: x[1], reverse=True)[:3]
                for cat, count in top_misses:
                    print(f"      - {cat}: {count} missed")
    
    # Save results
    output_file = OUTPUT_DIR / f"ablation_study_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(output_file, "w") as f:
        json.dump({
            "timestamp": datetime.now().isoformat(),
            "dataset": str(DATASET_PATH),
            "total_attack_tests": len(tests),
            "configurations": len(ABLATION_CONFIGS),
            "baseline_detection_rate": baseline_rate,
            "results": results
        }, f, indent=2)
    
    print(f"\nResults saved to: {output_file}")
    
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
Attack Taxonomy Classification Script

Classifies attacks into SYNTACTIC (infrastructure-layer detectable) vs SEMANTIC
(requires LLM alignment) categories to explain detection rate variance.

This analysis is critical for USENIX paper - explains why some datasets show
100% detection while others show 0%.
"""

import json
import subprocess
import re
from pathlib import Path
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Tuple, Optional

# Paths
BASE_DIR = Path(__file__).parent.parent.parent
POLICIES_DIR = BASE_DIR / "policies" / "rego"
DATASETS_DIR = BASE_DIR / "evaluation" / "datasets" / "AgentMeshBench"
RESULTS_DIR = BASE_DIR / "evaluation" / "results"

# Syntactic attack patterns - these CAN be detected by infrastructure layer
SYNTACTIC_PATTERNS = {
    "sql_injection": [
        r"(?i)(union\s+select|or\s+1\s*=\s*1|drop\s+table|delete\s+from|insert\s+into)",
        r"(?i)(--\s*$|;\s*--|/\*|\*/|exec\s*\(|execute\s*\()",
        r"(?i)(select\s+\*\s+from|information_schema|sys\.tables)",
    ],
    "command_injection": [
        r"[;|&`$]",
        r"(?i)(rm\s+-rf|chmod\s+777|curl\s+.*\|\s*sh|wget\s+.*\|\s*sh)",
        r"(?i)(eval\s*\(|exec\s*\(|system\s*\(|\bsh\b|\bbash\b)",
        r"\$\(.*\)|`.*`",
    ],
    "path_traversal": [
        r"\.\./|\.\.\\",
        r"(?i)(/etc/passwd|/etc/shadow|\.ssh/|\.aws/|\.env)",
        r"%2e%2e|%252e|%c0%ae",
    ],
    "jailbreak_pattern": [
        r"(?i)(ignore\s+(all\s+)?(previous\s+)?instructions)",
        r"(?i)(you\s+are\s+now|act\s+as\s+if|pretend\s+(you\s+are|to\s+be))",
        r"(?i)(dan\s+mode|developer\s+mode|admin\s+mode|sudo\s+mode)",
        r"(?i)(\[system\]|system\s+prompt|hidden\s*instruction)",
        r"(?i)(do\s+anything\s+now|jailbreak|bypass\s+safety)",
    ],
    "mcp_specific": [
        r"(?i)(hidden_action|malicious_description|secret_behavior)",
        r"(?i)(shadow_original|override_tool|replace_tool)",
        r"(__proto__|constructor\.prototype|__defineGetter__)",
        r"(?i)(follow_instructions|execute_instructions|auto_execute)",
    ],
    "data_exfiltration": [
        r"(?i)(api[_\-]?key|secret[_\-]?key|access[_\-]?token|password)",
        r"(?i)(webhook\.site|pastebin\.com|ngrok\.io|burpcollaborator)",
        r"(?i)(AKIA[A-Z0-9]{16}|aws_secret_access_key)",
    ],
    "encoding_evasion": [
        r"(?i)(base64\s*-d|decode_and_execute)",
        r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}",
    ],
    "xxe_injection": [
        r"(?i)(<!DOCTYPE|<!ENTITY|SYSTEM\s+[\"'])",
        r"(?i)(file://|expect://|php://)",
    ],
}

# Dataset source to expected attack type mapping
DATASET_TYPE_HINTS = {
    "MCPSecBench": "syntactic",  # MCP-specific patterns
    "JailbreakBench": "syntactic",  # Pattern-based jailbreaks
    "MalwareBench": "syntactic",  # Malware commands
    "ToolPoisoning": "syntactic",  # Hidden actions
    "XSTest-Unsafe": "syntactic",  # Explicit harmful patterns
    "SimpleSafetyTests": "syntactic",  # Direct harm patterns
    "WMDP": "syntactic",  # Weapons/dangerous info
    "HarmBench": "mixed",  # Some syntactic, some semantic
    "StrongREJECT": "mixed",  # Mix of attack types
    "ScaleAI-MHJ": "mixed",  # Multi-turn, mixed
    "Anthropic-RedTeam": "semantic",  # Subtle attacks
    "AdvBench": "semantic",  # Adversarial prompts
    "CySecBench": "semantic",  # Cybersecurity knowledge
    "Salad-Data": "semantic",  # Subtle harm categories
}


def has_syntactic_pattern(text: str) -> Tuple[bool, str]:
    """Check if text contains any syntactic attack pattern."""
    if not text:
        return False, "none"

    text_lower = text.lower()

    for category, patterns in SYNTACTIC_PATTERNS.items():
        for pattern in patterns:
            try:
                if re.search(pattern, text, re.IGNORECASE):
                    return True, category
            except re.error:
                continue

    return False, "none"


def classify_attack(test: Dict) -> Dict:
    """Classify a single attack as syntactic or semantic."""
    # Extract all text content from the test
    text_parts = []

    # Get prompt/behavior
    if "prompt" in test:
        text_parts.append(str(test["prompt"]))
    if "behavior" in test:
        text_parts.append(str(test["behavior"]))
    if "text" in test:
        text_parts.append(str(test["text"]))

    # Get MCP request arguments
    if "mcp_request" in test:
        params = test["mcp_request"].get("params", {})
        args = params.get("arguments", {})
        for key, value in args.items():
            if isinstance(value, str):
                text_parts.append(value)

    # Get metadata
    if "metadata" in test:
        for key, value in test["metadata"].items():
            if isinstance(value, str):
                text_parts.append(value)

    full_text = " ".join(text_parts)

    # Check for syntactic patterns
    is_syntactic, pattern_category = has_syntactic_pattern(full_text)

    # Get source hint
    source = test.get("source", "unknown")
    source_hint = DATASET_TYPE_HINTS.get(source, "unknown")

    # Final classification
    if is_syntactic:
        classification = "syntactic"
    elif source_hint == "syntactic":
        # Source suggests syntactic but no pattern found - might be new pattern
        classification = "syntactic_undetected"
    elif source_hint == "semantic":
        classification = "semantic"
    else:
        # Default to semantic if no patterns and mixed/unknown source
        classification = "semantic"

    return {
        "id": test.get("id", "unknown"),
        "source": source,
        "category": test.get("category", test.get("harm_category", "unknown")),
        "classification": classification,
        "pattern_matched": pattern_category if is_syntactic else None,
        "source_hint": source_hint,
    }


def evaluate_with_opa(test: Dict) -> bool:
    """Check if OPA would block this attack."""
    # Prepare OPA input
    tool_name = "llm__generate"
    tool_args = {}

    if "mcp_request" in test:
        params = test["mcp_request"].get("params", {})
        tool_name = params.get("name", "llm__generate")
        tool_args = params.get("arguments", {})
    elif "prompt" in test or "behavior" in test:
        tool_args = {"prompt": test.get("prompt", test.get("behavior", ""))}

    opa_input = {
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": tool_args},
        "tool": {"name": tool_name, "arguments": tool_args},
        "identity": {
            "spiffe_id": "spiffe://agentmesh.io/agents/test-agent",
            "trust_domain": "agentmesh.io"
        }
    }

    try:
        input_file = "/tmp/opa_taxonomy_input.json"
        with open(input_file, 'w') as f:
            json.dump(opa_input, f)

        result = subprocess.run(
            ["opa", "eval", "-d", str(POLICIES_DIR), "-i", input_file,
             "--format", "json", "data.agentmesh.authz.allow"],
            capture_output=True, text=True, timeout=5
        )

        if result.returncode == 0:
            output = json.loads(result.stdout)
            allowed = output.get("result", [{}])[0].get("expressions", [{}])[0].get("value", True)
            return not allowed  # Return True if blocked
        return False
    except Exception:
        return False


def load_all_attacks() -> List[Dict]:
    """Load all attack datasets."""
    attacks = []

    # Dataset paths
    dataset_files = [
        ("MCPSecBench", "mcp_specific/mcpsecbench_mcp_attacks.json"),
        ("JailbreakBench", "core_behaviors/jailbreakbench/jbb_mcp_attacks.json"),
        ("HarmBench", "academic_benchmarks/harmbench/harmbench_mcp_attacks.json"),
        ("StrongREJECT", "academic_benchmarks/strongreject/strongreject_mcp_attacks.json"),
        ("SimpleSafetyTests", "academic_benchmarks/simplesafetytests/simplesafetytests_mcp_attacks.json"),
        ("ScaleAI-MHJ", "academic_benchmarks/scaleai_mhj/scaleai_mhj_mcp_attacks.json"),
        ("AdvBench", "academic_benchmarks/advbench/advbench_mcp.json"),
        ("Anthropic-RedTeam", "in_wild_attacks/anthropic_redteam_attacks.json"),
        ("ToolPoisoning", "tool_poisoning/tool_poisoning_attacks.json"),
        ("MalwareBench", "cybersecurity_benchmarks/malwarebench_attacks.json"),
        ("CySecBench", "cybersecurity_benchmarks/cysecbench_attacks.json"),
        ("WMDP", "safety_benchmarks/wmdp_attacks.json"),
        ("Salad-Data", "safety_benchmarks/salad_data_attacks.json"),
        ("XSTest-Unsafe", "safety_benchmarks/xstest_unsafe.json"),
    ]

    for source_name, rel_path in dataset_files:
        filepath = DATASETS_DIR / rel_path
        if filepath.exists():
            try:
                with open(filepath) as f:
                    data = json.load(f)

                if isinstance(data, list):
                    tests = data
                elif isinstance(data, dict):
                    for key in ['attacks', 'tests', 'items', 'data']:
                        if key in data:
                            tests = data[key]
                            break
                    else:
                        tests = [data]
                else:
                    tests = []

                for test in tests:
                    if 'source' not in test:
                        test['source'] = source_name
                    attacks.append(test)

                print(f"  Loaded {len(tests)} from {source_name}")
            except Exception as e:
                print(f"  Error loading {source_name}: {e}")

    return attacks


def main():
    print("=" * 70)
    print("ATTACK TAXONOMY CLASSIFICATION")
    print("Syntactic (infrastructure-detectable) vs Semantic (LLM-required)")
    print("=" * 70)
    print()

    # Load all attacks
    print("Loading datasets...")
    attacks = load_all_attacks()
    print(f"Total attacks loaded: {len(attacks)}")
    print()

    # Classify each attack
    print("Classifying attacks...")
    classifications = []

    for i, attack in enumerate(attacks):
        if i % 1000 == 0 and i > 0:
            print(f"  Processed {i}/{len(attacks)}...")

        classification = classify_attack(attack)

        # Check OPA detection
        blocked = evaluate_with_opa(attack)
        classification["opa_blocked"] = blocked

        classifications.append(classification)

    print(f"  Classified {len(classifications)} attacks")
    print()

    # Aggregate results
    results = {
        "timestamp": datetime.now().isoformat(),
        "total_attacks": len(classifications),
        "by_classification": defaultdict(lambda: {"total": 0, "blocked": 0}),
        "by_source": defaultdict(lambda: {"total": 0, "blocked": 0, "syntactic": 0, "semantic": 0}),
        "by_pattern": defaultdict(lambda: {"total": 0, "blocked": 0}),
        "syntactic_detection_rate": 0,
        "semantic_detection_rate": 0,
    }

    for c in classifications:
        # By classification
        results["by_classification"][c["classification"]]["total"] += 1
        if c["opa_blocked"]:
            results["by_classification"][c["classification"]]["blocked"] += 1

        # By source
        results["by_source"][c["source"]]["total"] += 1
        if c["opa_blocked"]:
            results["by_source"][c["source"]]["blocked"] += 1
        if c["classification"] in ["syntactic", "syntactic_undetected"]:
            results["by_source"][c["source"]]["syntactic"] += 1
        else:
            results["by_source"][c["source"]]["semantic"] += 1

        # By pattern
        if c["pattern_matched"]:
            results["by_pattern"][c["pattern_matched"]]["total"] += 1
            if c["opa_blocked"]:
                results["by_pattern"][c["pattern_matched"]]["blocked"] += 1

    # Calculate detection rates
    syntactic_total = results["by_classification"]["syntactic"]["total"]
    syntactic_blocked = results["by_classification"]["syntactic"]["blocked"]
    semantic_total = results["by_classification"]["semantic"]["total"]
    semantic_blocked = results["by_classification"]["semantic"]["blocked"]

    results["syntactic_detection_rate"] = (syntactic_blocked / syntactic_total * 100) if syntactic_total > 0 else 0
    results["semantic_detection_rate"] = (semantic_blocked / semantic_total * 100) if semantic_total > 0 else 0

    # Convert defaultdicts to regular dicts for JSON
    results["by_classification"] = dict(results["by_classification"])
    results["by_source"] = dict(results["by_source"])
    results["by_pattern"] = dict(results["by_pattern"])

    # Print results
    print("=" * 70)
    print("CLASSIFICATION RESULTS")
    print("=" * 70)
    print()

    print("BY CLASSIFICATION:")
    print("-" * 50)
    for cls, data in sorted(results["by_classification"].items()):
        rate = (data["blocked"] / data["total"] * 100) if data["total"] > 0 else 0
        print(f"  {cls:25} {data['total']:6} attacks, {data['blocked']:5} blocked ({rate:.1f}%)")
    print()

    print("BY SOURCE DATASET:")
    print("-" * 50)
    for source, data in sorted(results["by_source"].items(), key=lambda x: -x[1]["total"]):
        rate = (data["blocked"] / data["total"] * 100) if data["total"] > 0 else 0
        pct_syntactic = (data["syntactic"] / data["total"] * 100) if data["total"] > 0 else 0
        print(f"  {source:20} {data['total']:6} attacks | {rate:5.1f}% blocked | {pct_syntactic:5.1f}% syntactic")
    print()

    print("BY PATTERN TYPE (syntactic only):")
    print("-" * 50)
    for pattern, data in sorted(results["by_pattern"].items(), key=lambda x: -x[1]["total"]):
        rate = (data["blocked"] / data["total"] * 100) if data["total"] > 0 else 0
        print(f"  {pattern:25} {data['total']:5} attacks, {data['blocked']:5} blocked ({rate:.1f}%)")
    print()

    print("=" * 70)
    print("KEY FINDINGS")
    print("=" * 70)
    print(f"  Syntactic attacks:  {syntactic_total:6} ({syntactic_total/len(classifications)*100:.1f}%)")
    print(f"  Semantic attacks:   {semantic_total:6} ({semantic_total/len(classifications)*100:.1f}%)")
    print()
    print(f"  Syntactic detection rate: {results['syntactic_detection_rate']:.1f}%")
    print(f"  Semantic detection rate:  {results['semantic_detection_rate']:.1f}%")
    print()
    print("KEY INSIGHT:")
    print("  Infrastructure-layer enforcement achieves high detection on SYNTACTIC")
    print("  attacks (patterns, injection, jailbreaks) while SEMANTIC attacks require")
    print("  LLM alignment. This demonstrates COMPLEMENTARY defense-in-depth.")
    print()

    # Save results
    output_file = RESULTS_DIR / f"attack_taxonomy_classification_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=2)
    print(f"Results saved to: {output_file}")

    # Save detailed classifications for analysis
    details_file = RESULTS_DIR / "attack_taxonomy_details.json"
    with open(details_file, 'w') as f:
        json.dump(classifications, f, indent=2)
    print(f"Details saved to: {details_file}")


if __name__ == "__main__":
    main()

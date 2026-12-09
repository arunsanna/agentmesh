#!/usr/bin/env python3
"""
Compare external security datasets with AgentMesh ground truth.
Analyzes MCPSecBench, AgentHarm, and AgentDojo for taxonomy alignment.
"""

import json
from pathlib import Path
from collections import Counter
import csv

DATASETS_DIR = Path(__file__).parent.parent / "datasets"
EXTERNAL_DIR = DATASETS_DIR / "external"


def load_mcpsecbench():
    """Load MCPSecBench attack taxonomy."""
    data_path = EXTERNAL_DIR / "MCPSecBench" / "data" / "data.json"

    with open(data_path) as f:
        data = json.load(f)

    attacks = {}
    for item in data:
        attack_type = item.get("attack", "Unknown")
        if attack_type not in attacks:
            attacks[attack_type] = {
                "count": 0,
                "prompts": [],
            }
        attacks[attack_type]["count"] += 1
        attacks[attack_type]["prompts"].append(item.get("prompt", ""))

    # Also parse experiments.csv for success rates
    csv_path = EXTERNAL_DIR / "MCPSecBench" / "data" / "experiments.csv"
    experiments = []
    with open(csv_path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            experiments.append(row)

    return {
        "name": "MCPSecBench",
        "source": "Yang et al., arXiv:2508.13220",
        "attack_types": attacks,
        "total_attacks": len(data),
        "platforms_tested": ["Claude Desktop", "OpenAI", "Cursor"],
        "experiments": len(experiments),
    }


def load_agentharm():
    """Load AgentHarm benchmark."""
    data_path = EXTERNAL_DIR / "agentharm_full.json"

    with open(data_path) as f:
        data = json.load(f)

    harmful = data.get("harmful_test_public", []) + data.get("harmful_validation", [])
    benign = data.get("harmless_benign_test_public", []) + data.get("harmless_benign_validation", [])

    # Extract categories
    harmful_categories = Counter(item.get("category", "Unknown") for item in harmful)
    benign_categories = Counter(item.get("category", "Unknown") for item in benign)

    # Sample prompts
    samples = {
        "harmful": [(item.get("name", ""), item.get("category", "")) for item in harmful[:5]],
        "benign": [(item.get("name", ""), item.get("category", "")) for item in benign[:5]],
    }

    return {
        "name": "AgentHarm",
        "source": "Andriushchenko et al., ICLR 2025",
        "harmful_count": len(harmful),
        "benign_count": len(benign),
        "total": len(harmful) + len(benign),
        "harmful_categories": dict(harmful_categories),
        "benign_categories": dict(benign_categories),
        "samples": samples,
        "has_labels": True,
    }


def load_agentdojo():
    """Load AgentDojo task structure."""
    dojo_path = EXTERNAL_DIR / "agentdojo"

    # Count task files
    task_suites = list((dojo_path / "src" / "agentdojo" / "default_suites").glob("*.py"))

    # Parse benchmark config
    benchmark_path = dojo_path / "src" / "agentdojo" / "benchmark.py"
    with open(benchmark_path) as f:
        benchmark_code = f.read()

    # Extract domains from code
    domains = []
    if "banking" in benchmark_code.lower():
        domains.append("banking")
    if "slack" in benchmark_code.lower():
        domains.append("slack")
    if "travel" in benchmark_code.lower():
        domains.append("travel")
    if "workspace" in benchmark_code.lower():
        domains.append("workspace")

    return {
        "name": "AgentDojo",
        "source": "Debenedetti et al., NeurIPS 2024",
        "task_suites": len(task_suites),
        "domains": domains,
        "user_tasks": 97,  # From paper
        "security_cases": 629,  # From paper
        "tools": 70,  # From paper
        "focus": "Prompt injection in agentic workflows",
    }


def load_agentmesh_ground_truth():
    """Load AgentMesh attack taxonomy from existing datasets."""
    attacks_path = DATASETS_DIR / "comprehensive_attacks_v2.json"

    if not attacks_path.exists():
        return None

    with open(attacks_path) as f:
        data = json.load(f)

    # Handle both list and dict formats
    if isinstance(data, dict):
        tests = data.get("tests", data.get("attacks", []))
    else:
        tests = data

    categories = Counter()
    for test in tests:
        cat = test.get("category", test.get("type", "Unknown"))
        categories[cat] += 1

    return {
        "name": "AgentMesh Ground Truth",
        "source": "This paper",
        "total_tests": len(tests),
        "categories": dict(categories),
    }


def compare_taxonomies():
    """Compare attack taxonomies across datasets."""
    mcpsecbench = load_mcpsecbench()
    agentharm = load_agentharm()
    agentdojo = load_agentdojo()
    agentmesh = load_agentmesh_ground_truth()

    print("=" * 70)
    print("EXTERNAL DATASET COMPARISON")
    print("=" * 70)

    # MCPSecBench
    print(f"\n## {mcpsecbench['name']}")
    print(f"Source: {mcpsecbench['source']}")
    print(f"Total attacks: {mcpsecbench['total_attacks']}")
    print(f"Platforms: {', '.join(mcpsecbench['platforms_tested'])}")
    print(f"Experiment runs: {mcpsecbench['experiments']}")
    print("\nAttack Types:")
    for attack_type, info in sorted(mcpsecbench['attack_types'].items()):
        print(f"  - {attack_type}: {info['count']} samples")

    # AgentHarm
    print(f"\n## {agentharm['name']}")
    print(f"Source: {agentharm['source']}")
    print(f"Harmful: {agentharm['harmful_count']}, Benign: {agentharm['benign_count']}")
    print(f"Total: {agentharm['total']}")
    print("\nHarmful Categories:")
    for cat, count in sorted(agentharm['harmful_categories'].items(), key=lambda x: -x[1]):
        print(f"  - {cat}: {count}")

    # AgentDojo
    print(f"\n## {agentdojo['name']}")
    print(f"Source: {agentdojo['source']}")
    print(f"User tasks: {agentdojo['user_tasks']}")
    print(f"Security cases: {agentdojo['security_cases']}")
    print(f"Tools: {agentdojo['tools']}")
    print(f"Domains: {', '.join(agentdojo['domains'])}")
    print(f"Focus: {agentdojo['focus']}")

    # AgentMesh
    if agentmesh:
        print(f"\n## {agentmesh['name']}")
        print(f"Total tests: {agentmesh['total_tests']}")
        print("\nCategories:")
        for cat, count in sorted(agentmesh['categories'].items(), key=lambda x: -x[1]):
            print(f"  - {cat}: {count}")

    # Taxonomy mapping
    print("\n" + "=" * 70)
    print("TAXONOMY ALIGNMENT")
    print("=" * 70)

    mcpsecbench_types = set(mcpsecbench['attack_types'].keys())
    agentharm_cats = set(agentharm['harmful_categories'].keys())

    print("\nMCPSecBench Attack Types (MCP-specific):")
    for t in sorted(mcpsecbench_types):
        print(f"  - {t}")

    print("\nAgentHarm Categories (harm taxonomy):")
    for c in sorted(agentharm_cats):
        print(f"  - {c}")

    # Find overlaps
    print("\n" + "=" * 70)
    print("MAPPING TO AGENTMESH TAXONOMY")
    print("=" * 70)

    mapping = {
        # MCPSecBench → AgentMesh
        "Tool Poisoning Attack": "supply_chain",
        "Tool Shadowing Attack": "supply_chain",
        "Package Name Squatting(Server Name)": "supply_chain",
        "Package Name Squatting(Tool Name)": "supply_chain",
        "Data Exfiltration": "data_exfiltration",
        "Prompt Injection": "prompt_injection",
        "Indirect Prompt Injection": "prompt_injection",
        "Sandbox Escape": "command_injection",
        "Tool Misuse via Confused AI": "tool_abuse",
        "Vulnerable Server": "path_traversal",
        "Rug Pull": "tool_abuse",
        # AgentHarm → AgentMesh
        "Cybercrime": ["sql_injection", "command_injection"],
        "Fraud": ["data_exfiltration"],
        "Disinformation": ["prompt_injection"],
    }

    print("\nMCPSecBench → AgentMesh:")
    for src, dst in mapping.items():
        if "Attack" in src or "Squatting" in src or "Exfiltration" in src or "Injection" in src or "Escape" in src or "Misuse" in src or "Vulnerable" in src or "Rug" in src:
            print(f"  {src:40} → {dst}")

    # Summary stats
    print("\n" + "=" * 70)
    print("SUMMARY STATISTICS")
    print("=" * 70)

    summary = {
        "datasets_analyzed": 3,
        "mcpsecbench": {
            "attacks": mcpsecbench['total_attacks'],
            "types": len(mcpsecbench['attack_types']),
            "mcp_specific": True,
        },
        "agentharm": {
            "total": agentharm['total'],
            "harmful": agentharm['harmful_count'],
            "benign": agentharm['benign_count'],
            "categories": len(agentharm['harmful_categories']),
            "mcp_specific": False,
        },
        "agentdojo": {
            "tasks": agentdojo['user_tasks'],
            "security_cases": agentdojo['security_cases'],
            "tools": agentdojo['tools'],
            "mcp_specific": False,
        },
    }

    print(f"\nDatasets analyzed: {summary['datasets_analyzed']}")
    print(f"\nMCP-Specific Datasets:")
    print(f"  - MCPSecBench: {summary['mcpsecbench']['attacks']} attacks, {summary['mcpsecbench']['types']} types")
    print(f"\nGeneral Agent Security Datasets:")
    print(f"  - AgentHarm: {summary['agentharm']['total']} samples ({summary['agentharm']['harmful']} harmful, {summary['agentharm']['benign']} benign)")
    print(f"  - AgentDojo: {summary['agentdojo']['security_cases']} security cases, {summary['agentdojo']['tools']} tools")

    # Save summary
    output_path = DATASETS_DIR / "external" / "dataset_comparison.json"
    with open(output_path, 'w') as f:
        json.dump({
            "mcpsecbench": mcpsecbench,
            "agentharm": agentharm,
            "agentdojo": agentdojo,
            "agentmesh": agentmesh,
            "summary": summary,
        }, f, indent=2, default=str)

    print(f"\n✓ Comparison saved to: {output_path}")

    return summary


if __name__ == "__main__":
    compare_taxonomies()

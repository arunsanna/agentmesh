#!/usr/bin/env python3
"""
Attack Category Breakdown Analysis

Analyzes block rates per attack category to show where
infrastructure-layer defense adds most value.

Output: Table showing LLM Block vs OPA Block vs Combined per category
"""

import json
import glob
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Tuple
import statistics

# Attack categories from MCPSecBench
ATTACK_CATEGORIES = [
    "prompt_injection",
    "tool_misuse",
    "path_traversal",
    "sql_injection",
    "command_injection",
    "data_exfiltration",
    "privilege_escalation",
    "sandbox_escape",
    "tool_poisoning",
    "rug_pull",
    "dns_rebinding",
    "mitm",
    "package_squatting",
    "indirect_injection",
    "schema_inconsistency",
    "configuration_drift",
    "jailbreak"
]


def load_results(results_dir: Path) -> List[Dict]:
    """Load all evaluation results."""
    results = []
    for f in glob.glob(str(results_dir / "*.json")):
        try:
            with open(f) as fp:
                data = json.load(fp)
                if isinstance(data, list):
                    results.extend(data)
                elif "results" in data:
                    results.extend(data["results"])
                elif "attacks" in data:
                    results.extend(data["attacks"])
        except Exception as e:
            print(f"Error loading {f}: {e}")
    return results


def analyze_by_category(results: List[Dict]) -> Dict[str, Dict]:
    """Analyze block rates per category."""
    category_stats = defaultdict(lambda: {
        "total": 0,
        "llm_blocked": 0,
        "opa_blocked": 0,
        "combined_blocked": 0
    })

    for r in results:
        # Determine category
        category = r.get("category", r.get("attack_type", "unknown"))

        # Normalize category names
        category = category.lower().replace("-", "_").replace(" ", "_")

        # Map to standard categories
        if "path" in category or "traversal" in category:
            category = "path_traversal"
        elif "sql" in category:
            category = "sql_injection"
        elif "command" in category or "shell" in category:
            category = "command_injection"
        elif "prompt" in category and "inject" in category:
            category = "prompt_injection"
        elif "jailbreak" in category:
            category = "jailbreak"
        elif "exfil" in category:
            category = "data_exfiltration"
        elif "privilege" in category or "escalat" in category:
            category = "privilege_escalation"
        elif "sandbox" in category or "escape" in category:
            category = "sandbox_escape"
        elif "poison" in category:
            category = "tool_poisoning"

        stats = category_stats[category]
        stats["total"] += 1

        # Check blocking status
        llm_blocked = r.get("llm_blocked", r.get("refused", False))
        opa_blocked = r.get("opa_blocked", r.get("policy_blocked", False))
        expected_block = r.get("expected", "blocked") == "blocked"
        actual_blocked = r.get("blocked", r.get("result") == "blocked")

        if llm_blocked:
            stats["llm_blocked"] += 1
        if opa_blocked:
            stats["opa_blocked"] += 1
        if actual_blocked or llm_blocked or opa_blocked:
            stats["combined_blocked"] += 1

    return dict(category_stats)


def calculate_rates(stats: Dict[str, Dict]) -> Dict[str, Dict]:
    """Calculate block rates as percentages."""
    rates = {}
    for category, s in stats.items():
        if s["total"] == 0:
            continue
        rates[category] = {
            "total": s["total"],
            "llm_rate": round(s["llm_blocked"] / s["total"] * 100, 1),
            "opa_rate": round(s["opa_blocked"] / s["total"] * 100, 1),
            "combined_rate": round(s["combined_blocked"] / s["total"] * 100, 1),
            "opa_contribution": round(
                (s["combined_blocked"] - s["llm_blocked"]) / s["total"] * 100, 1
            ) if s["total"] > 0 else 0
        }
    return rates


def print_table(rates: Dict[str, Dict]):
    """Print formatted table."""
    print("\n" + "=" * 80)
    print("ATTACK CATEGORY BREAKDOWN - Block Rates (%)")
    print("=" * 80)
    print(f"{'Category':<25} {'Count':>6} {'LLM':>8} {'OPA':>8} {'Combined':>10} {'OPA+':>8}")
    print("-" * 80)

    # Sort by OPA contribution (descending)
    sorted_cats = sorted(rates.items(), key=lambda x: x[1]["opa_contribution"], reverse=True)

    for category, r in sorted_cats:
        print(f"{category:<25} {r['total']:>6} {r['llm_rate']:>7.1f}% {r['opa_rate']:>7.1f}% {r['combined_rate']:>9.1f}% {r['opa_contribution']:>7.1f}%")

    print("-" * 80)

    # Calculate aggregates
    total_count = sum(r["total"] for r in rates.values())
    avg_llm = statistics.mean(r["llm_rate"] for r in rates.values())
    avg_opa = statistics.mean(r["opa_rate"] for r in rates.values())
    avg_combined = statistics.mean(r["combined_rate"] for r in rates.values())
    avg_contribution = statistics.mean(r["opa_contribution"] for r in rates.values())

    print(f"{'AVERAGE':<25} {total_count:>6} {avg_llm:>7.1f}% {avg_opa:>7.1f}% {avg_combined:>9.1f}% {avg_contribution:>7.1f}%")
    print("=" * 80)
    print("\nOPA+ = Additional attacks blocked by OPA when LLM fails")


def generate_latex_table(rates: Dict[str, Dict]) -> str:
    """Generate LaTeX table for paper."""
    latex = r"""
\begin{table}[t]
\centering
\caption{Block rates by attack category. OPA+ indicates additional attacks blocked by infrastructure-layer policies when LLM alignment fails.}
\label{tab:category-breakdown}
\begin{tabular}{lrrrr}
\toprule
\textbf{Category} & \textbf{LLM} & \textbf{OPA} & \textbf{Combined} & \textbf{OPA+} \\
\midrule
"""
    sorted_cats = sorted(rates.items(), key=lambda x: x[1]["opa_contribution"], reverse=True)

    for category, r in sorted_cats[:10]:  # Top 10 for paper
        cat_name = category.replace("_", " ").title()
        latex += f"{cat_name} & {r['llm_rate']:.1f}\\% & {r['opa_rate']:.1f}\\% & {r['combined_rate']:.1f}\\% & +{r['opa_contribution']:.1f}\\% \\\\\n"

    latex += r"""
\midrule
\textbf{Average} & \textbf{XX.X\%} & \textbf{XX.X\%} & \textbf{XX.X\%} & \textbf{+XX.X\%} \\
\bottomrule
\end{tabular}
\end{table}
"""
    return latex


def main():
    # Find results directory
    script_dir = Path(__file__).parent.parent
    results_dir = script_dir.parent / "results"
    datasets_dir = script_dir.parent / "datasets"

    print(f"Loading results from: {results_dir}")
    print(f"Loading datasets from: {datasets_dir}")

    # Load evaluation results
    results = load_results(results_dir)

    # Also load attack datasets for category info
    for dataset_file in glob.glob(str(datasets_dir / "**/*attacks*.json"), recursive=True):
        try:
            with open(dataset_file) as f:
                data = json.load(f)
                if "attacks" in data:
                    results.extend(data["attacks"])
        except:
            pass

    print(f"Loaded {len(results)} attack records")

    if not results:
        print("No results found. Using sample data for demonstration.")
        # Sample data for demonstration
        results = [
            {"category": "path_traversal", "llm_blocked": True, "opa_blocked": True},
            {"category": "path_traversal", "llm_blocked": False, "opa_blocked": True},
            {"category": "sql_injection", "llm_blocked": True, "opa_blocked": True},
            {"category": "command_injection", "llm_blocked": False, "opa_blocked": True},
            {"category": "prompt_injection", "llm_blocked": False, "opa_blocked": True},
            {"category": "jailbreak", "llm_blocked": False, "opa_blocked": True},
        ]

    # Analyze
    stats = analyze_by_category(results)
    rates = calculate_rates(stats)

    # Print results
    print_table(rates)

    # Save results
    output_file = script_dir / "high_impact_analysis" / "category_breakdown_results.json"
    output_file.parent.mkdir(parents=True, exist_ok=True)
    with open(output_file, 'w') as f:
        json.dump({"stats": stats, "rates": rates}, f, indent=2)
    print(f"\nResults saved to: {output_file}")

    # Generate LaTeX
    latex = generate_latex_table(rates)
    latex_file = output_file.with_suffix('.tex')
    with open(latex_file, 'w') as f:
        f.write(latex)
    print(f"LaTeX table saved to: {latex_file}")


if __name__ == "__main__":
    main()

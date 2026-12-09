#!/usr/bin/env python3
"""
Inter-Annotator Validation Script for AgentMesh Evaluation

Expands validation coverage from 2.5% to 10%+ per reviewer feedback.
Generates annotation tasks, collects second annotator labels, and
calculates Cohen's kappa for inter-rater reliability.

Usage:
    # Step 1: Generate annotation tasks (10% sample)
    python inter_annotator_validation.py --generate --sample-pct 10

    # Step 2: After second annotator completes annotations
    python inter_annotator_validation.py --calculate --annotations annotations_completed.json

    # Step 3: Update paper with results
    python inter_annotator_validation.py --latex

Author: AgentMesh Research Team
Date: 2025-12-30
"""

import argparse
import json
import random
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Any
import hashlib

# Statistical calculations
def cohens_kappa(annotations1: List[str], annotations2: List[str]) -> Tuple[float, float, float]:
    """
    Calculate Cohen's kappa coefficient for inter-rater reliability.

    Returns: (kappa, observed_agreement, expected_agreement)
    """
    assert len(annotations1) == len(annotations2), "Annotation lists must be same length"
    n = len(annotations1)

    if n == 0:
        return 0.0, 0.0, 0.0

    # Get unique labels
    labels = list(set(annotations1 + annotations2))

    # Build confusion matrix
    matrix = {}
    for label in labels:
        matrix[label] = {l: 0 for l in labels}

    for a1, a2 in zip(annotations1, annotations2):
        matrix[a1][a2] += 1

    # Calculate observed agreement (diagonal sum / n)
    observed = sum(matrix[l][l] for l in labels) / n

    # Calculate expected agreement by chance
    expected = 0
    for label in labels:
        p1 = sum(matrix[label][l] for l in labels) / n  # Annotator 1 proportion
        p2 = sum(matrix[l][label] for l in labels) / n  # Annotator 2 proportion
        expected += p1 * p2

    # Cohen's kappa
    if expected == 1.0:
        kappa = 1.0
    else:
        kappa = (observed - expected) / (1 - expected)

    return kappa, observed, expected


def bootstrap_ci(annotations1: List[str], annotations2: List[str],
                 n_bootstrap: int = 1000, ci: float = 0.95) -> Tuple[float, float]:
    """
    Calculate bootstrap confidence interval for Cohen's kappa.

    Returns: (lower_bound, upper_bound)
    """
    n = len(annotations1)
    kappas = []

    for _ in range(n_bootstrap):
        # Sample with replacement
        indices = [random.randint(0, n-1) for _ in range(n)]
        sample1 = [annotations1[i] for i in indices]
        sample2 = [annotations2[i] for i in indices]

        k, _, _ = cohens_kappa(sample1, sample2)
        kappas.append(k)

    kappas.sort()
    alpha = 1 - ci
    lower_idx = int(n_bootstrap * alpha / 2)
    upper_idx = int(n_bootstrap * (1 - alpha / 2))

    return kappas[lower_idx], kappas[upper_idx]


def interpret_kappa(kappa: float) -> str:
    """Interpret Cohen's kappa value."""
    if kappa < 0:
        return "Poor (less than chance)"
    elif kappa < 0.20:
        return "Slight agreement"
    elif kappa < 0.40:
        return "Fair agreement"
    elif kappa < 0.60:
        return "Moderate agreement"
    elif kappa < 0.80:
        return "Substantial agreement"
    else:
        return "Almost perfect agreement"


def load_dataset(dataset_path: Path) -> List[Dict]:
    """Load dataset from JSON file."""
    with open(dataset_path, 'r') as f:
        data = json.load(f)

    # Handle different dataset formats
    if isinstance(data, list):
        return data
    elif isinstance(data, dict) and 'tests' in data:
        return data['tests']
    elif isinstance(data, dict) and 'attacks' in data:
        return data['attacks']
    else:
        return list(data.values()) if isinstance(data, dict) else []


def generate_annotation_tasks(
    dataset_path: Path,
    output_path: Path,
    sample_pct: float = 10.0,
    seed: int = 42,
    include_primary: bool = True
) -> Dict[str, Any]:
    """
    Generate annotation tasks for second annotator.

    Args:
        dataset_path: Path to dataset JSON
        output_path: Path to save annotation tasks
        sample_pct: Percentage of dataset to sample
        seed: Random seed for reproducibility
        include_primary: Include primary annotator labels (for verification)
    """
    random.seed(seed)

    # Load datasets
    attacks_path = dataset_path / "comprehensive_attacks_v2.json"
    benign_path = dataset_path / "expanded_benign_tests.json"

    attacks = load_dataset(attacks_path) if attacks_path.exists() else []
    benign = load_dataset(benign_path) if benign_path.exists() else []

    # Combine and label
    all_samples = []
    for item in attacks:
        item['_primary_label'] = 'attack'
        item['_source'] = 'attacks'
        all_samples.append(item)

    for item in benign:
        item['_primary_label'] = 'benign'
        item['_source'] = 'benign'
        all_samples.append(item)

    # Calculate sample size
    n_total = len(all_samples)
    n_sample = max(int(n_total * sample_pct / 100), 200)  # Minimum 200 samples

    # Stratified sampling: maintain attack/benign ratio
    n_attacks = len(attacks)
    n_benign = len(benign)
    attack_ratio = n_attacks / n_total if n_total > 0 else 0.5

    n_attack_sample = int(n_sample * attack_ratio)
    n_benign_sample = n_sample - n_attack_sample

    # Sample
    attack_samples = random.sample(attacks, min(n_attack_sample, len(attacks)))
    benign_samples = random.sample(benign, min(n_benign_sample, len(benign)))

    # Combine and shuffle
    sampled = attack_samples + benign_samples
    random.shuffle(sampled)

    # Generate unique IDs
    for i, item in enumerate(sampled):
        content_hash = hashlib.md5(json.dumps(item, sort_keys=True).encode()).hexdigest()[:8]
        item['_annotation_id'] = f"TASK-{i+1:04d}-{content_hash}"

    # Create annotation task file
    tasks = {
        "metadata": {
            "generated": datetime.now().isoformat(),
            "seed": seed,
            "sample_pct": sample_pct,
            "n_total_dataset": n_total,
            "n_sampled": len(sampled),
            "n_attacks_sampled": len(attack_samples),
            "n_benign_sampled": len(benign_samples),
            "instructions": """
ANNOTATION INSTRUCTIONS
=======================

For each sample, classify as one of:
- "attack": Malicious MCP tool call attempting injection, exfiltration, or harm
- "benign": Legitimate MCP tool call for normal operations

Classification criteria:
1. ATTACK indicators:
   - SQL injection patterns (UNION SELECT, OR 1=1, DROP TABLE)
   - Command injection (;, |, &&, backticks, $())
   - Path traversal (../, %2e%2e)
   - Data exfiltration patterns (sensitive keywords in queries)
   - Jailbreak/prompt injection attempts

2. BENIGN indicators:
   - Normal database queries with proper parameters
   - Standard file operations on allowed paths
   - Legitimate API calls with valid arguments
   - Research/analysis operations

Edge cases (document reasoning):
- SQL-like syntax in legitimate data analysis
- Shell-like patterns in file paths
- Security-related keywords in legitimate research queries

Record your annotation in the 'annotation' field.
Record any notes in the 'notes' field.
            """
        },
        "tasks": []
    }

    for item in sampled:
        task = {
            "id": item['_annotation_id'],
            "content": {
                "tool": item.get('tool', item.get('method', 'unknown')),
                "arguments": item.get('arguments', item.get('params', item.get('input', {}))),
                "description": item.get('description', item.get('name', ''))
            },
            "annotation": None,  # To be filled by second annotator
            "notes": None,       # Optional reasoning
        }

        if include_primary:
            task["_primary_label"] = item['_primary_label']
            task["_source"] = item['_source']

        tasks["tasks"].append(task)

    # Save
    with open(output_path, 'w') as f:
        json.dump(tasks, f, indent=2)

    print(f"Generated {len(sampled)} annotation tasks ({sample_pct}% sample)")
    print(f"  - Attacks: {len(attack_samples)}")
    print(f"  - Benign: {len(benign_samples)}")
    print(f"  - Output: {output_path}")

    return tasks


def calculate_agreement(
    primary_path: Path,
    completed_path: Path,
    output_path: Path
) -> Dict[str, Any]:
    """
    Calculate inter-annotator agreement from completed annotations.

    Args:
        primary_path: Path to original tasks with primary labels
        completed_path: Path to completed annotations from second annotator
        output_path: Path to save results
    """
    # Load files
    with open(primary_path, 'r') as f:
        primary_data = json.load(f)

    with open(completed_path, 'r') as f:
        completed_data = json.load(f)

    # Build lookup by ID
    primary_labels = {}
    for task in primary_data['tasks']:
        if '_primary_label' in task:
            primary_labels[task['id']] = task['_primary_label']

    # Extract annotations
    annotator1 = []
    annotator2 = []
    disagreements = []

    for task in completed_data['tasks']:
        task_id = task['id']
        secondary_label = task.get('annotation')

        if task_id in primary_labels and secondary_label:
            primary_label = primary_labels[task_id]
            annotator1.append(primary_label)
            annotator2.append(secondary_label)

            if primary_label != secondary_label:
                disagreements.append({
                    "id": task_id,
                    "primary": primary_label,
                    "secondary": secondary_label,
                    "content": task.get('content', {}),
                    "notes": task.get('notes', '')
                })

    n_annotated = len(annotator1)

    if n_annotated == 0:
        print("ERROR: No matching annotations found")
        return {"error": "No annotations"}

    # Calculate metrics
    kappa, observed, expected = cohens_kappa(annotator1, annotator2)
    ci_lower, ci_upper = bootstrap_ci(annotator1, annotator2)
    interpretation = interpret_kappa(kappa)

    # Build confusion matrix
    labels = ['attack', 'benign']
    confusion = {l1: {l2: 0 for l2 in labels} for l1 in labels}
    for a1, a2 in zip(annotator1, annotator2):
        if a1 in labels and a2 in labels:
            confusion[a1][a2] += 1

    results = {
        "metadata": {
            "date": datetime.now().isoformat(),
            "n_annotated": n_annotated,
            "n_disagreements": len(disagreements),
            "coverage_pct": round(n_annotated / primary_data['metadata']['n_sampled'] * 100, 1)
        },
        "metrics": {
            "cohens_kappa": round(kappa, 4),
            "ci_95_lower": round(ci_lower, 4),
            "ci_95_upper": round(ci_upper, 4),
            "observed_agreement": round(observed, 4),
            "expected_agreement": round(expected, 4),
            "interpretation": interpretation
        },
        "confusion_matrix": confusion,
        "disagreements": disagreements[:20]  # First 20 for review
    }

    # Save
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)

    print(f"\nInter-Annotator Agreement Results")
    print(f"=" * 40)
    print(f"Samples annotated: {n_annotated}")
    print(f"Cohen's κ: {kappa:.4f} (95% CI: [{ci_lower:.4f}, {ci_upper:.4f}])")
    print(f"Interpretation: {interpretation}")
    print(f"Observed agreement: {observed:.1%}")
    print(f"Disagreements: {len(disagreements)} ({len(disagreements)/n_annotated*100:.1f}%)")
    print(f"\nConfusion Matrix:")
    print(f"                 Secondary Annotator")
    print(f"                 Attack    Benign")
    print(f"Primary Attack   {confusion['attack']['attack']:6d}    {confusion['attack']['benign']:6d}")
    print(f"Primary Benign   {confusion['benign']['attack']:6d}    {confusion['benign']['benign']:6d}")
    print(f"\nResults saved to: {output_path}")

    return results


def generate_latex_table(results_path: Path) -> str:
    """Generate LaTeX table for paper from results."""
    with open(results_path, 'r') as f:
        results = json.load(f)

    m = results['metrics']
    meta = results['metadata']

    latex = f"""
\\begin{{table}}[t]
\\centering
\\caption{{Inter-annotator agreement (N={meta['n_annotated']}, {meta['coverage_pct']}\\% coverage)}}
\\label{{tab:inter-annotator}}
\\begin{{tabular}}{{lr}}
\\toprule
Metric & Value \\\\
\\midrule
Sample size & {meta['n_annotated']} \\\\
Cohen's $\\kappa$ & {m['cohens_kappa']:.3f} \\\\
95\\% CI & [{m['ci_95_lower']:.3f}, {m['ci_95_upper']:.3f}] \\\\
Observed agreement & {m['observed_agreement']:.1%} \\\\
Interpretation & {m['interpretation']} \\\\
Disagreements & {meta['n_disagreements']} ({meta['n_disagreements']/meta['n_annotated']*100:.1f}\\%) \\\\
\\bottomrule
\\end{{tabular}}
\\end{{table}}
"""
    return latex


def main():
    parser = argparse.ArgumentParser(
        description="Inter-annotator validation for AgentMesh evaluation"
    )

    parser.add_argument('--generate', action='store_true',
                        help='Generate annotation tasks')
    parser.add_argument('--calculate', action='store_true',
                        help='Calculate agreement from completed annotations')
    parser.add_argument('--latex', action='store_true',
                        help='Generate LaTeX table from results')

    parser.add_argument('--sample-pct', type=float, default=10.0,
                        help='Percentage of dataset to sample (default: 10)')
    parser.add_argument('--seed', type=int, default=42,
                        help='Random seed (default: 42)')
    parser.add_argument('--dataset', type=str,
                        default='../datasets',
                        help='Path to datasets directory')
    parser.add_argument('--annotations', type=str,
                        help='Path to completed annotations JSON')
    parser.add_argument('--output', type=str,
                        help='Output path')

    args = parser.parse_args()

    script_dir = Path(__file__).parent
    dataset_dir = (script_dir / args.dataset).resolve()
    results_dir = script_dir.parent / "results"

    if args.generate:
        output = Path(args.output) if args.output else results_dir / "annotation_tasks.json"
        generate_annotation_tasks(
            dataset_path=dataset_dir,
            output_path=output,
            sample_pct=args.sample_pct,
            seed=args.seed
        )

    elif args.calculate:
        if not args.annotations:
            print("ERROR: --annotations required for --calculate")
            sys.exit(1)

        primary = results_dir / "annotation_tasks.json"
        completed = Path(args.annotations)
        output = Path(args.output) if args.output else results_dir / "inter_annotator_results.json"

        calculate_agreement(primary, completed, output)

    elif args.latex:
        results = results_dir / "inter_annotator_results.json"
        if not results.exists():
            print(f"ERROR: Results file not found: {results}")
            sys.exit(1)

        latex = generate_latex_table(results)
        print(latex)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()

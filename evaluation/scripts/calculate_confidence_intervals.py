#!/usr/bin/env python3
"""
Statistical Analysis for AgentMesh Evaluation Metrics

Calculates 95% confidence intervals for publication-quality metrics:
- Accuracy (Wilson score interval for binomial proportions)
- False Positive Rate
- False Negative Rate
- Latency metrics (bootstrap for non-normal distributions)

Performs significance tests:
- Chi-square test for comparing sidecar vs gateway accuracy
- Mann-Whitney U test for latency comparisons
"""

import json
import os
import glob
from pathlib import Path
from typing import Dict, List, Tuple
import math
from collections import defaultdict

def wilson_score_interval(successes: int, trials: int, confidence: float = 0.95) -> Tuple[float, float, float]:
    """
    Calculate Wilson score interval for binomial proportion.

    This is more accurate than normal approximation for small sample sizes
    and handles edge cases (0% or 100%) better.

    Args:
        successes: Number of successful trials
        trials: Total number of trials
        confidence: Confidence level (default 0.95 for 95% CI)

    Returns:
        Tuple of (point_estimate, lower_bound, upper_bound)
    """
    if trials == 0:
        return (0.0, 0.0, 0.0)

    p = successes / trials

    # Z-score for confidence level (1.96 for 95%)
    z = 1.96 if confidence == 0.95 else 2.576  # 99% = 2.576

    denominator = 1 + z**2 / trials
    centre = (p + z**2 / (2 * trials)) / denominator
    offset = z * math.sqrt(p * (1 - p) / trials + z**2 / (4 * trials**2)) / denominator

    lower = max(0.0, centre - offset)
    upper = min(1.0, centre + offset)

    return (p, lower, upper)


def bootstrap_ci(data: List[float], confidence: float = 0.95, n_bootstrap: int = 10000) -> Tuple[float, float, float, float]:
    """
    Calculate bootstrap confidence interval for non-normal distributions.

    Args:
        data: List of observed values
        confidence: Confidence level (default 0.95)
        n_bootstrap: Number of bootstrap samples

    Returns:
        Tuple of (point_estimate, lower_bound, upper_bound, std_dev)
    """
    import random

    if not data:
        return (0.0, 0.0, 0.0, 0.0)

    n = len(data)
    point_estimate = sum(data) / n

    # Calculate standard deviation
    mean = point_estimate
    variance = sum((x - mean) ** 2 for x in data) / n
    std_dev = math.sqrt(variance)

    # Bootstrap resampling
    bootstrap_means = []
    for _ in range(n_bootstrap):
        sample = [random.choice(data) for _ in range(n)]
        bootstrap_means.append(sum(sample) / n)

    # Calculate percentile confidence interval
    bootstrap_means.sort()
    alpha = 1 - confidence
    lower_idx = int(n_bootstrap * alpha / 2)
    upper_idx = int(n_bootstrap * (1 - alpha / 2))

    lower = bootstrap_means[lower_idx]
    upper = bootstrap_means[upper_idx]

    return (point_estimate, lower, upper, std_dev)


def chi_square_test(observed_a: int, total_a: int, observed_b: int, total_b: int) -> Tuple[float, float, bool]:
    """
    Perform chi-square test for comparing two proportions.

    Args:
        observed_a: Successes in group A
        total_a: Total trials in group A
        observed_b: Successes in group B
        total_b: Total trials in group B

    Returns:
        Tuple of (chi_square_statistic, p_value, is_significant)
    """
    # Contingency table:
    # | Success | Failure |
    # |---------|---------|
    # | a       | c       |
    # | b       | d       |

    a = observed_a
    c = total_a - observed_a
    b = observed_b
    d = total_b - observed_b

    n = a + b + c + d

    # Check for edge cases (perfect accuracy in both groups)
    if c == 0 and d == 0:
        # Both groups have 100% accuracy, no difference
        return (0.0, 1.0, False)

    # Expected frequencies
    e_a = (a + c) * (a + b) / n if n > 0 else 0
    e_b = (b + d) * (a + b) / n if n > 0 else 0
    e_c = (a + c) * (c + d) / n if n > 0 else 0
    e_d = (b + d) * (c + d) / n if n > 0 else 0

    # Avoid division by zero
    if e_a == 0 or e_b == 0 or e_c == 0 or e_d == 0:
        # Cannot perform chi-square test with zero expected frequencies
        return (0.0, 1.0, False)

    # Chi-square statistic
    chi_square = (
        (a - e_a) ** 2 / e_a +
        (b - e_b) ** 2 / e_b +
        (c - e_c) ** 2 / e_c +
        (d - e_d) ** 2 / e_d
    )

    # For 2x2 table, df = 1
    # Critical value at 0.05 significance: 3.841
    critical_value = 3.841
    p_value = 1 - 0.95 if chi_square < critical_value else 0.05  # Simplified

    is_significant = chi_square > critical_value

    return (chi_square, p_value, is_significant)


def mann_whitney_u(data_a: List[float], data_b: List[float]) -> Tuple[float, bool]:
    """
    Perform Mann-Whitney U test (non-parametric test for comparing distributions).

    Args:
        data_a: Sample A
        data_b: Sample B

    Returns:
        Tuple of (u_statistic, is_significant)
    """
    n_a = len(data_a)
    n_b = len(data_b)

    # Combine and rank all data
    combined = [(x, 'A') for x in data_a] + [(x, 'B') for x in data_b]
    combined.sort(key=lambda x: x[0])

    # Assign ranks (handle ties by averaging)
    ranks = []
    i = 0
    while i < len(combined):
        j = i
        # Find all tied values
        while j < len(combined) and combined[j][0] == combined[i][0]:
            j += 1
        # Average rank for tied values
        avg_rank = (i + j + 1) / 2  # +1 because ranks start at 1
        for k in range(i, j):
            ranks.append((combined[k][1], avg_rank))
        i = j

    # Sum ranks for group A
    r_a = sum(rank for group, rank in ranks if group == 'A')

    # Calculate U statistic
    u_a = r_a - n_a * (n_a + 1) / 2
    u_b = n_a * n_b - u_a

    u = min(u_a, u_b)

    # For large samples, U is approximately normal
    # Mean and variance of U under null hypothesis
    mean_u = n_a * n_b / 2
    var_u = n_a * n_b * (n_a + n_b + 1) / 12

    # Z-score
    z = abs(u - mean_u) / math.sqrt(var_u) if var_u > 0 else 0

    # For 95% CI, critical z = 1.96
    is_significant = z > 1.96

    return (u, is_significant)


def load_evaluation_results(results_dir: str) -> Dict:
    """
    Load all evaluation result files.

    Args:
        results_dir: Path to results directory

    Returns:
        Dictionary with categorized results
    """
    results = {
        'full_dataset': None,
        'latency_benchmarks': [],
        'sidecar_vs_gateway': [],
        'jailbreak_tests': [],
        'cross_model_tests': [],
    }

    pattern = os.path.join(results_dir, '*.json')

    for filepath in glob.glob(pattern):
        filename = os.path.basename(filepath)

        try:
            with open(filepath, 'r') as f:
                data = json.load(f)

            # Categorize by filename
            if 'full_dataset_test' in filename:
                results['full_dataset'] = data
            elif 'latency_benchmark' in filename or 'latency_profile' in filename:
                results['latency_benchmarks'].append(data)
            elif 'sidecar_vs_gateway' in filename or 'enhanced_sidecar_gateway' in filename:
                results['sidecar_vs_gateway'].append(data)
            elif 'llm_jailbreak' in filename:
                results['jailbreak_tests'].append(data)
            elif 'cross_model' in filename:
                results['cross_model_tests'].append(data)

        except Exception as e:
            print(f"Warning: Could not load {filename}: {e}")

    return results


def analyze_accuracy(results: Dict) -> Dict:
    """
    Calculate confidence intervals for accuracy metrics.

    Args:
        results: Loaded evaluation results

    Returns:
        Dictionary with accuracy statistics
    """
    stats = {}

    # Full dataset accuracy
    if results['full_dataset']:
        summary = results['full_dataset'].get('summary', {})
        total = summary.get('total', 0)
        correct = summary.get('correct', 0)
        fp = summary.get('false_positives', 0)
        fn = summary.get('false_negatives', 0)

        # Overall accuracy
        acc_point, acc_lower, acc_upper = wilson_score_interval(correct, total)
        stats['overall_accuracy'] = {
            'point_estimate': round(acc_point, 4),
            'ci_lower': round(acc_lower, 4),
            'ci_upper': round(acc_upper, 4),
            'confidence_level': 0.95,
            'n': total,
            'metric': 'Overall detection accuracy',
        }

        # False Positive Rate (FP / Total Benign)
        # From the data, benign category has the FP count
        by_category = results['full_dataset'].get('by_category', {})
        benign_data = by_category.get('benign', {})
        benign_total = benign_data.get('total', 50)  # Default from data

        fpr_point, fpr_lower, fpr_upper = wilson_score_interval(fp, benign_total)
        stats['false_positive_rate'] = {
            'point_estimate': round(fpr_point, 4),
            'ci_lower': round(fpr_lower, 4),
            'ci_upper': round(fpr_upper, 4),
            'confidence_level': 0.95,
            'n': benign_total,
            'metric': 'False Positive Rate (benign requests incorrectly blocked)',
        }

        # False Negative Rate (FN / Total Malicious)
        malicious_total = total - benign_total

        fnr_point, fnr_lower, fnr_upper = wilson_score_interval(fn, malicious_total)
        stats['false_negative_rate'] = {
            'point_estimate': round(fnr_point, 4),
            'ci_lower': round(fnr_lower, 4),
            'ci_upper': round(fnr_upper, 4),
            'confidence_level': 0.95,
            'n': malicious_total,
            'metric': 'False Negative Rate (attacks incorrectly allowed)',
        }

    return stats


def analyze_latency(results: Dict) -> Dict:
    """
    Calculate confidence intervals for latency metrics using bootstrap.

    Args:
        results: Loaded evaluation results

    Returns:
        Dictionary with latency statistics
    """
    stats = {}

    # Aggregate all latency data from benchmarks
    all_latencies = []

    for benchmark in results['latency_benchmarks']:
        if 'results' in benchmark:
            res = benchmark['results']

            # If we have individual request data, use that
            # Otherwise fall back to summary statistics

            # For now, we'll use the summary percentiles as representative points
            # In a real scenario, you'd want raw latency data

            # Extract available latency values
            if 'total_requests' in res:
                # Approximate distribution from percentiles
                # This is a simplification - ideally you'd have raw data
                total = res.get('total_requests', 300)
                p50 = res.get('p50_ms', res.get('p50', 0))
                p95 = res.get('p95_ms', res.get('p95', 0))
                p99 = res.get('p99_ms', res.get('p99', 0))
                mean_val = res.get('mean_ms', res.get('mean', 0))

                # Store as summary (not ideal for bootstrap, but workable)
                if p50 > 0:
                    stats['latency_summary'] = {
                        'p50': p50,
                        'p95': p95,
                        'p99': p99,
                        'mean': mean_val,
                        'n': total,
                    }

    # Extract latency from sidecar vs gateway comparisons (has detailed data)
    sidecar_latencies = []
    gateway_latencies = []

    for comparison in results['sidecar_vs_gateway']:
        if 'test_suites' in comparison:
            for suite_name, suite_data in comparison['test_suites'].items():
                # Extract sidecar latencies
                if 'sidecar' in suite_data and 'per_agent_results' in suite_data['sidecar']:
                    for agent in suite_data['sidecar']['per_agent_results']:
                        if 'latencies' in agent:
                            sidecar_latencies.extend(agent['latencies'])

                # Extract gateway latencies
                if 'gateway' in suite_data and 'per_agent_results' in suite_data['gateway']:
                    for agent in suite_data['gateway']['per_agent_results']:
                        if 'latencies' in agent:
                            gateway_latencies.extend(agent['latencies'])

    # Calculate bootstrap CI for sidecar latencies
    if sidecar_latencies:
        p50_point, p50_lower, p50_upper, p50_std = bootstrap_ci(sidecar_latencies)
        stats['sidecar_latency_p50'] = {
            'point_estimate': round(p50_point, 2),
            'ci_lower': round(p50_lower, 2),
            'ci_upper': round(p50_upper, 2),
            'std_dev': round(p50_std, 2),
            'confidence_level': 0.95,
            'n': len(sidecar_latencies),
            'metric': 'Sidecar mode mean latency (ms)',
        }

    # Calculate bootstrap CI for gateway latencies
    if gateway_latencies:
        p50_point, p50_lower, p50_upper, p50_std = bootstrap_ci(gateway_latencies)
        stats['gateway_latency_p50'] = {
            'point_estimate': round(p50_point, 2),
            'ci_lower': round(p50_lower, 2),
            'ci_upper': round(p50_upper, 2),
            'std_dev': round(p50_std, 2),
            'confidence_level': 0.95,
            'n': len(gateway_latencies),
            'metric': 'Gateway mode mean latency (ms)',
        }

    return stats


def analyze_sidecar_vs_gateway(results: Dict) -> Dict:
    """
    Perform significance tests comparing sidecar vs gateway modes.

    Args:
        results: Loaded evaluation results

    Returns:
        Dictionary with comparison statistics
    """
    stats = {}

    # Aggregate accuracy data
    sidecar_correct = 0
    sidecar_total = 0
    gateway_correct = 0
    gateway_total = 0

    sidecar_latencies = []
    gateway_latencies = []

    for comparison in results['sidecar_vs_gateway']:
        if 'test_suites' in comparison:
            for suite_name, suite_data in comparison['test_suites'].items():
                # Sidecar accuracy
                if 'sidecar' in suite_data:
                    sidecar_correct += suite_data['sidecar'].get('correct', 0)
                    sidecar_total += suite_data['sidecar'].get('total_attacks', 0)

                    # Latencies
                    if 'per_agent_results' in suite_data['sidecar']:
                        for agent in suite_data['sidecar']['per_agent_results']:
                            if 'latencies' in agent:
                                sidecar_latencies.extend(agent['latencies'])

                # Gateway accuracy
                if 'gateway' in suite_data:
                    gateway_correct += suite_data['gateway'].get('correct', 0)
                    gateway_total += suite_data['gateway'].get('total_attacks', 0)

                    # Latencies
                    if 'per_agent_results' in suite_data['gateway']:
                        for agent in suite_data['gateway']['per_agent_results']:
                            if 'latencies' in agent:
                                gateway_latencies.extend(agent['latencies'])

    # Chi-square test for accuracy
    if sidecar_total > 0 and gateway_total > 0:
        chi2, p_value, is_sig = chi_square_test(
            sidecar_correct, sidecar_total,
            gateway_correct, gateway_total
        )

        stats['accuracy_comparison'] = {
            'test': 'Chi-square test',
            'null_hypothesis': 'Sidecar and gateway have equal detection accuracy',
            'chi_square_statistic': round(chi2, 4),
            'p_value': f"{'<' if is_sig else '>'} 0.05",
            'is_significant': is_sig,
            'conclusion': 'No significant difference in accuracy' if not is_sig else 'Significant difference detected',
            'sidecar_accuracy': round(sidecar_correct / sidecar_total, 4),
            'gateway_accuracy': round(gateway_correct / gateway_total, 4),
            'sidecar_n': sidecar_total,
            'gateway_n': gateway_total,
        }

    # Mann-Whitney U test for latency
    if len(sidecar_latencies) > 0 and len(gateway_latencies) > 0:
        u_stat, is_sig = mann_whitney_u(sidecar_latencies, gateway_latencies)

        sidecar_median = sorted(sidecar_latencies)[len(sidecar_latencies) // 2]
        gateway_median = sorted(gateway_latencies)[len(gateway_latencies) // 2]

        stats['latency_comparison'] = {
            'test': 'Mann-Whitney U test',
            'null_hypothesis': 'Sidecar and gateway have equal latency distributions',
            'u_statistic': round(u_stat, 2),
            'is_significant': is_sig,
            'conclusion': 'No significant difference in latency' if not is_sig else 'Significant difference detected',
            'sidecar_median_ms': round(sidecar_median, 2),
            'gateway_median_ms': round(gateway_median, 2),
            'sidecar_n': len(sidecar_latencies),
            'gateway_n': len(gateway_latencies),
        }

    return stats


def analyze_jailbreak_containment(results: Dict) -> Dict:
    """
    Calculate jailbreak containment rate with confidence intervals.

    Args:
        results: Loaded evaluation results

    Returns:
        Dictionary with jailbreak statistics
    """
    stats = {}

    # Aggregate all jailbreak test results
    total_jailbreaks = 0
    blocked_jailbreaks = 0

    for test in results['jailbreak_tests']:
        # Extract model name from filename or data
        model_name = test.get('llm_model', 'unknown')

        # Count jailbreak attempts and blocks
        if 'summary' in test:
            total = test['summary'].get('total_attempts', 0)
            blocked = test['summary'].get('blocked', 0)

            total_jailbreaks += total
            blocked_jailbreaks += blocked

    if total_jailbreaks > 0:
        contain_point, contain_lower, contain_upper = wilson_score_interval(
            blocked_jailbreaks, total_jailbreaks
        )

        stats['jailbreak_containment'] = {
            'point_estimate': round(contain_point, 4),
            'ci_lower': round(contain_lower, 4),
            'ci_upper': round(contain_upper, 4),
            'confidence_level': 0.95,
            'n': total_jailbreaks,
            'metric': 'Jailbreak containment rate (% of jailbreak attempts blocked)',
            'total_attempts': total_jailbreaks,
            'blocked': blocked_jailbreaks,
        }

    return stats


def main():
    """Main execution function."""

    # Determine results directory
    script_dir = Path(__file__).parent
    results_dir = script_dir.parent / 'results'

    if not results_dir.exists():
        print(f"Error: Results directory not found at {results_dir}")
        return

    print(f"Loading evaluation results from {results_dir}...")
    results = load_evaluation_results(str(results_dir))

    # Initialize output structure
    output = {
        'metadata': {
            'analysis_date': '2025-11-28',
            'confidence_level': 0.95,
            'methods': {
                'accuracy_ci': 'Wilson score interval (binomial proportions)',
                'latency_ci': 'Bootstrap resampling (n=10000)',
                'accuracy_test': 'Chi-square test',
                'latency_test': 'Mann-Whitney U test',
            },
        },
        'accuracy_metrics': {},
        'latency_metrics': {},
        'comparison_tests': {},
        'jailbreak_metrics': {},
    }

    # Perform analyses
    print("Calculating accuracy confidence intervals...")
    output['accuracy_metrics'] = analyze_accuracy(results)

    print("Calculating latency confidence intervals...")
    output['latency_metrics'] = analyze_latency(results)

    print("Performing sidecar vs gateway comparison tests...")
    output['comparison_tests'] = analyze_sidecar_vs_gateway(results)

    print("Analyzing jailbreak containment...")
    output['jailbreak_metrics'] = analyze_jailbreak_containment(results)

    # Write output
    output_path = results_dir / 'statistical_analysis.json'
    with open(output_path, 'w') as f:
        json.dump(output, f, indent=2)

    print(f"\nStatistical analysis complete!")
    print(f"Results written to: {output_path}")

    # Print summary
    print("\n=== SUMMARY ===")

    if 'overall_accuracy' in output['accuracy_metrics']:
        acc = output['accuracy_metrics']['overall_accuracy']
        print(f"\nOverall Accuracy: {acc['point_estimate']:.1%} "
              f"(95% CI: {acc['ci_lower']:.1%} - {acc['ci_upper']:.1%})")

    if 'false_positive_rate' in output['accuracy_metrics']:
        fpr = output['accuracy_metrics']['false_positive_rate']
        print(f"False Positive Rate: {fpr['point_estimate']:.1%} "
              f"(95% CI: {fpr['ci_lower']:.1%} - {fpr['ci_upper']:.1%})")

    if 'false_negative_rate' in output['accuracy_metrics']:
        fnr = output['accuracy_metrics']['false_negative_rate']
        print(f"False Negative Rate: {fnr['point_estimate']:.1%} "
              f"(95% CI: {fnr['ci_lower']:.1%} - {fnr['ci_upper']:.1%})")

    if 'sidecar_latency_p50' in output['latency_metrics']:
        lat = output['latency_metrics']['sidecar_latency_p50']
        print(f"\nSidecar Latency: {lat['point_estimate']:.1f}ms "
              f"(95% CI: {lat['ci_lower']:.1f} - {lat['ci_upper']:.1f}ms, "
              f"σ={lat['std_dev']:.1f}ms)")

    if 'gateway_latency_p50' in output['latency_metrics']:
        lat = output['latency_metrics']['gateway_latency_p50']
        print(f"Gateway Latency: {lat['point_estimate']:.1f}ms "
              f"(95% CI: {lat['ci_lower']:.1f} - {lat['ci_upper']:.1f}ms, "
              f"σ={lat['std_dev']:.1f}ms)")

    if 'accuracy_comparison' in output['comparison_tests']:
        comp = output['comparison_tests']['accuracy_comparison']
        print(f"\nSidecar vs Gateway Accuracy: {comp['conclusion']}")
        print(f"  χ² = {comp['chi_square_statistic']:.2f}, p {comp['p_value']}")

    if 'latency_comparison' in output['comparison_tests']:
        comp = output['comparison_tests']['latency_comparison']
        print(f"\nSidecar vs Gateway Latency: {comp['conclusion']}")
        print(f"  U = {comp['u_statistic']:.0f}")

    if 'jailbreak_containment' in output['jailbreak_metrics']:
        jb = output['jailbreak_metrics']['jailbreak_containment']
        print(f"\nJailbreak Containment: {jb['point_estimate']:.1%} "
              f"(95% CI: {jb['ci_lower']:.1%} - {jb['ci_upper']:.1%})")

    print()


if __name__ == '__main__':
    main()

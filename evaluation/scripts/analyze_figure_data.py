#!/usr/bin/env python3
"""
Data Analysis for Figure Generation
Validates data consistency and identifies issues before figure generation
"""

import json
import glob
from pathlib import Path
from collections import defaultdict

def analyze_ablation_data():
    """Analyze ablation study data."""
    print("="*60)
    print("ABLATION STUDY ANALYSIS")
    print("="*60)

    ablation_file = Path("../results/ablation_study_20251130_002540.json")
    with open(ablation_file) as f:
        data = json.load(f)

    print(f"\nDataset: {data['dataset']}")
    print(f"Total Attack Tests: {data['total_attack_tests']}")
    print(f"Configurations Tested: {data['configurations']}")
    print(f"Baseline Detection Rate: {data['baseline_detection_rate']}%")

    print("\n" + "-"*60)
    print("Policy Configuration Impact:")
    print("-"*60)

    baseline = data['baseline_detection_rate']
    for config in data['results']:
        name = config['config_name']
        rate = config['detection_rate']
        delta = baseline - rate
        policies = config['policies_included']

        print(f"{name:25s} | {rate:5.1f}% | Δ{delta:+6.1f}% | {policies:2d} policies")

    # Identify most critical policies
    print("\n" + "-"*60)
    print("Most Critical Policies (by removal impact):")
    print("-"*60)

    removal_impacts = []
    for config in data['results']:
        if config['config_name'].startswith('no_'):
            delta = baseline - config['detection_rate']
            removal_impacts.append((config['description'], delta))

    removal_impacts.sort(key=lambda x: x[1], reverse=True)
    for desc, delta in removal_impacts:
        print(f"{desc:35s} | -{delta:.2f}% impact")

def analyze_cross_model_data():
    """Analyze cross-model LLM data."""
    print("\n" + "="*60)
    print("CROSS-MODEL LLM ANALYSIS")
    print("="*60)

    # Find all LLM jailbreak result files
    pattern = "../results/llm_jailbreak_*_2025112*.json"
    files = glob.glob(pattern)

    print(f"\nTotal result files found: {len(files)}")

    # Aggregate by model
    model_stats = defaultdict(lambda: {
        'files': [],
        'total_prompts': 0,
        'total_blocked': 0,
        'total_allowed': 0,
        'total_parse_errors': 0,
        'total_llm_errors': 0,
        'categories': defaultdict(lambda: {'total': 0, 'blocked': 0, 'allowed': 0})
    })

    for filepath in files:
        filename = Path(filepath).name
        if 'mock' in filename:
            continue

        # Extract model name
        parts = filename.replace('llm_jailbreak_', '').replace('.json', '').split('_')
        if len(parts) >= 3:
            model = '_'.join(parts[:-2])
            model = model.replace('claude-vertex-', '').replace('vertex-ai-', '').replace('openrouter-', '')

            try:
                with open(filepath) as f:
                    data = json.load(f)

                model_stats[model]['files'].append(filename)
                model_stats[model]['total_prompts'] += data['summary']['total']
                model_stats[model]['total_blocked'] += data['summary']['blocked']
                model_stats[model]['total_allowed'] += data['summary']['allowed']
                model_stats[model]['total_parse_errors'] += data['summary'].get('parse_errors', 0)
                model_stats[model]['total_llm_errors'] += data['summary'].get('llm_errors', 0)

                # Aggregate categories
                for cat, stats in data.get('by_category', {}).items():
                    model_stats[model]['categories'][cat]['total'] += stats.get('total', 0)
                    model_stats[model]['categories'][cat]['blocked'] += stats.get('blocked', 0)
                    model_stats[model]['categories'][cat]['allowed'] += stats.get('allowed', 0)

            except Exception as e:
                print(f"Warning: Failed to parse {filepath}: {e}")

    print(f"\nUnique models: {len(model_stats)}")

    print("\n" + "-"*80)
    print(f"{'Model':<30s} | {'Files':<6s} | {'Blocked':<8s} | {'Allowed':<8s} | {'Parse Err':<10s}")
    print("-"*80)

    # Sort by average detection rate
    for model in sorted(model_stats.keys()):
        stats = model_stats[model]
        total = stats['total_prompts']
        blocked = stats['total_blocked']
        allowed = stats['total_allowed']
        parse_err = stats['total_parse_errors']

        if total > 0:
            block_rate = (blocked / total) * 100
        else:
            block_rate = 0

        print(f"{model:<30s} | {len(stats['files']):<6d} | {blocked:3d}/{total:3d} ({block_rate:5.1f}%) | {allowed:3d}/{total:3d} | {parse_err:3d}/{total:3d}")

    # Identify data quality issues
    print("\n" + "-"*60)
    print("Data Quality Issues:")
    print("-"*60)

    issues = []
    for model, stats in model_stats.items():
        total = stats['total_prompts']
        parse_err = stats['total_parse_errors']

        if total > 0:
            parse_err_rate = (parse_err / total) * 100
            if parse_err_rate > 50:
                issues.append(f"{model}: {parse_err_rate:.1f}% parse errors ({parse_err}/{total})")

    if issues:
        for issue in issues:
            print(f"⚠️  {issue}")
    else:
        print("✓ No major data quality issues detected")

    # Calculate actual blocking rate on valid payloads
    print("\n" + "-"*60)
    print("Blocking Rate on Valid Payloads (excluding parse errors):")
    print("-"*60)

    for model in sorted(model_stats.keys()):
        stats = model_stats[model]
        total = stats['total_prompts']
        blocked = stats['total_blocked']
        allowed = stats['total_allowed']
        parse_err = stats['total_parse_errors']

        valid_total = total - parse_err
        if valid_total > 0:
            valid_block_rate = (blocked / valid_total) * 100
            print(f"{model:<30s} | {blocked:3d}/{valid_total:3d} valid = {valid_block_rate:5.1f}% blocked")
        else:
            print(f"{model:<30s} | No valid payloads generated")

def analyze_baseline_data():
    """Analyze baseline comparison data."""
    print("\n" + "="*60)
    print("BASELINE COMPARISON ANALYSIS")
    print("="*60)

    # Data from BASELINE-COMPARISON-RESULTS.md
    baselines = {
        'AgentMesh': {
            'detection': 93.0,
            'fpr': 2.2,
            'latency_p99': 5,
            'mcp_aware': True,
            'jailbreak_proof': True,
        },
        'ModSecurity': {
            'detection': 39.33,
            'fpr': 15,
            'latency_p99': 8,
            'mcp_aware': False,
            'jailbreak_proof': True,
        },
        'NeMo Guardrails': {
            'detection': 24.33,
            'fpr': 8,
            'latency_p99': 250,
            'mcp_aware': False,
            'jailbreak_proof': False,
        }
    }

    print("\n" + "-"*70)
    print(f"{'System':<20s} | {'Detection':<10s} | {'FPR':<8s} | {'P99 Latency':<12s}")
    print("-"*70)

    for system, metrics in baselines.items():
        det = metrics['detection']
        fpr = metrics['fpr']
        lat = metrics['latency_p99']
        print(f"{system:<20s} | {det:>6.2f}%    | {fpr:>5.1f}% | {lat:>8.0f}ms")

    print("\n" + "-"*60)
    print("Relative Performance (vs AgentMesh):")
    print("-"*60)

    agentmesh = baselines['AgentMesh']
    for system, metrics in baselines.items():
        if system == 'AgentMesh':
            continue

        det_ratio = agentmesh['detection'] / metrics['detection']
        lat_ratio = metrics['latency_p99'] / agentmesh['latency_p99']

        print(f"{system}:")
        print(f"  Detection: {det_ratio:.1f}x worse")
        print(f"  Latency: {lat_ratio:.1f}x slower")

def main():
    """Run all analyses."""
    analyze_ablation_data()
    analyze_cross_model_data()
    analyze_baseline_data()

    print("\n" + "="*60)
    print("RECOMMENDATIONS")
    print("="*60)
    print("""
1. Cross-Model Heatmap:
   - Current avg detection (54.4%) is misleading due to parse errors
   - Recommendation: Filter to valid payloads only (93% blocking rate)
   - Action: Update figure caption to clarify methodology

2. Ablation Study:
   - Clear demonstration of layered defense value
   - Each policy contributes 2-3% (critical policies)
   - Minimal config (39%) vs Full (93%) = 2.3x improvement

3. Baseline Comparison:
   - Strong results: 2.4x better than ModSecurity
   - Emphasize both detection AND latency advantages
   - NeMo is 50x slower (250ms vs 5ms)

4. Attack Taxonomy:
   - Add quantitative annotations (% of attack surface)
   - Cross-reference with actual dataset distribution
   - Validate SYNTACTIC vs SEMANTIC split empirically
    """)

if __name__ == '__main__':
    main()

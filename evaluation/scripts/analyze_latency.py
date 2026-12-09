#!/usr/bin/env python3
"""
Latency Analysis Script for AgentMesh Load Tests

Parses load test results from k6 and generates summary tables and visualizations.

Usage:
    python analyze_latency.py <summary_json_file>
    python analyze_latency.py evaluation/results/load_tests/summary_20250128_153045.json

Output:
    - Console table with latency metrics
    - JSON file with analyzed results
    - Optional CSV export
"""

import json
import sys
import csv
from pathlib import Path
from typing import Dict, List, Any
from datetime import datetime
from dataclasses import dataclass, asdict


@dataclass
class LatencyResult:
    """Latency test result for a single RPS level"""
    rps: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    avg_ms: float
    min_ms: float
    max_ms: float
    total_requests: int
    actual_rps: float
    success_rate: float
    error_rate: float


def load_summary(file_path: Path) -> Dict[str, Any]:
    """Load k6 summary JSON file"""
    with open(file_path, 'r') as f:
        return json.load(f)


def parse_results(summary: Dict[str, Any]) -> List[LatencyResult]:
    """Parse k6 results into LatencyResult objects"""
    results = []

    for test_result in summary.get('results', []):
        config = test_result.get('test_config', {})
        latency = test_result.get('latency', {})
        requests = test_result.get('requests', {})

        result = LatencyResult(
            rps=config.get('rps_level', 0),
            p50_ms=round(latency.get('p50_ms', 0), 2),
            p95_ms=round(latency.get('p95_ms', 0), 2),
            p99_ms=round(latency.get('p99_ms', 0), 2),
            avg_ms=round(latency.get('avg_ms', 0), 2),
            min_ms=round(latency.get('min_ms', 0), 2),
            max_ms=round(latency.get('max_ms', 0), 2),
            total_requests=requests.get('total', 0),
            actual_rps=round(requests.get('rate', 0), 2),
            success_rate=round(requests.get('success_rate', 0) * 100, 2),
            error_rate=round(requests.get('error_rate', 0) * 100, 2),
        )
        results.append(result)

    # Sort by RPS
    results.sort(key=lambda x: x.rps)
    return results


def print_table(results: List[LatencyResult]):
    """Print formatted table of results"""
    print("\n" + "=" * 100)
    print("AgentMesh Load Test Results - Latency Analysis")
    print("=" * 100)
    print()

    # Header
    header = f"{'RPS':<8} {'P50 (ms)':<10} {'P95 (ms)':<10} {'P99 (ms)':<10} {'Avg (ms)':<10} {'Total Req':<12} {'Success %':<11} {'Error %':<10}"
    print(header)
    print("-" * 100)

    # Data rows
    for result in results:
        row = (
            f"{result.rps:<8} "
            f"{result.p50_ms:<10} "
            f"{result.p95_ms:<10} "
            f"{result.p99_ms:<10} "
            f"{result.avg_ms:<10} "
            f"{result.total_requests:<12} "
            f"{result.success_rate:<11} "
            f"{result.error_rate:<10}"
        )
        print(row)

    print("-" * 100)
    print()


def print_detailed_analysis(results: List[LatencyResult]):
    """Print detailed analysis with key findings"""
    print("=" * 100)
    print("Detailed Analysis")
    print("=" * 100)
    print()

    # Find P99 threshold compliance
    compliant_rps = [r for r in results if r.p99_ms < 5.0]
    non_compliant_rps = [r for r in results if r.p99_ms >= 5.0]

    print("P99 Latency Targets (<5ms):")
    if compliant_rps:
        max_compliant = max(compliant_rps, key=lambda x: x.rps)
        print(f"  ✓ Target met up to {max_compliant.rps} RPS (P99: {max_compliant.p99_ms}ms)")
    else:
        print(f"  ✗ Target NOT met at any tested RPS level")

    if non_compliant_rps:
        min_non_compliant = min(non_compliant_rps, key=lambda x: x.rps)
        print(f"  ✗ Target exceeded at {min_non_compliant.rps} RPS (P99: {min_non_compliant.p99_ms}ms)")

    print()

    # Success rate analysis
    print("Success Rate Analysis:")
    high_success = [r for r in results if r.success_rate >= 95.0]
    if high_success:
        max_stable = max(high_success, key=lambda x: x.rps)
        print(f"  ✓ >95% success rate maintained up to {max_stable.rps} RPS ({max_stable.success_rate}%)")
    else:
        print(f"  ✗ No RPS level achieved >95% success rate")

    print()

    # Latency degradation
    print("Latency Degradation:")
    if len(results) >= 2:
        baseline = results[0]
        peak = results[-1]
        p99_increase = ((peak.p99_ms - baseline.p99_ms) / baseline.p99_ms) * 100 if baseline.p99_ms > 0 else 0
        print(f"  P99 at {baseline.rps} RPS:   {baseline.p99_ms}ms")
        print(f"  P99 at {peak.rps} RPS:   {peak.p99_ms}ms")
        print(f"  Degradation:              {p99_increase:.1f}% increase")

    print()

    # Throughput analysis
    print("Throughput Analysis:")
    for result in results:
        variance = abs(result.actual_rps - result.rps) / result.rps * 100 if result.rps > 0 else 0
        status = "✓" if variance < 10 else "✗"
        print(f"  {status} Target {result.rps} RPS → Actual {result.actual_rps} RPS ({variance:.1f}% variance)")

    print()


def generate_paper_table(results: List[LatencyResult]) -> str:
    """Generate LaTeX table for paper"""
    latex = []
    latex.append("% AgentMesh Load Test Results")
    latex.append("\\begin{table}[h]")
    latex.append("\\centering")
    latex.append("\\caption{AgentMesh Latency Under Varying Load}")
    latex.append("\\label{tab:load-test-latency}")
    latex.append("\\begin{tabular}{rrrrrr}")
    latex.append("\\toprule")
    latex.append("RPS & P50 (ms) & P95 (ms) & P99 (ms) & Total Req & Error Rate (\\%) \\\\")
    latex.append("\\midrule")

    for result in results:
        latex.append(
            f"{result.rps} & {result.p50_ms} & {result.p95_ms} & "
            f"{result.p99_ms} & {result.total_requests:,} & {result.error_rate} \\\\"
        )

    latex.append("\\bottomrule")
    latex.append("\\end{tabular}")
    latex.append("\\end{table}")

    return "\n".join(latex)


def save_outputs(results: List[LatencyResult], output_dir: Path):
    """Save analysis results to various formats"""
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # JSON output
    json_file = output_dir / f"latency_analysis_{timestamp}.json"
    with open(json_file, 'w') as f:
        json.dump({
            'timestamp': datetime.now().isoformat(),
            'results': [asdict(r) for r in results]
        }, f, indent=2)
    print(f"✓ JSON saved: {json_file}")

    # CSV output
    csv_file = output_dir / f"latency_analysis_{timestamp}.csv"
    with open(csv_file, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=asdict(results[0]).keys())
        writer.writeheader()
        for result in results:
            writer.writerow(asdict(result))
    print(f"✓ CSV saved: {csv_file}")

    # LaTeX table
    latex_file = output_dir / f"latency_table_{timestamp}.tex"
    with open(latex_file, 'w') as f:
        f.write(generate_paper_table(results))
    print(f"✓ LaTeX table saved: {latex_file}")

    # Summary for paper (benchmarks file)
    benchmarks_file = output_dir / "latency_benchmarks.json"
    benchmark_summary = {
        "experiment": "P99 Latency Under Load",
        "timestamp": datetime.now().isoformat(),
        "methodology": {
            "tool": "k6",
            "test_duration_seconds": 60,
            "request_mix": "benign and attack requests (5:1 ratio)",
            "executor": "constant-arrival-rate"
        },
        "results": [
            {
                "rps": r.rps,
                "p50_ms": r.p50_ms,
                "p95_ms": r.p95_ms,
                "p99_ms": r.p99_ms,
                "success_rate_pct": r.success_rate,
                "error_rate_pct": r.error_rate,
                "total_requests": r.total_requests
            }
            for r in results
        ],
        "key_findings": {
            "max_rps_under_5ms_p99": max([r.rps for r in results if r.p99_ms < 5.0], default=0),
            "max_stable_rps": max([r.rps for r in results if r.success_rate >= 95.0], default=0),
            "meets_production_target": any(r.rps >= 1000 and r.p99_ms < 5.0 for r in results)
        }
    }

    with open(benchmarks_file, 'w') as f:
        json.dump(benchmark_summary, f, indent=2)
    print(f"✓ Benchmark summary saved: {benchmarks_file}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python analyze_latency.py <summary_json_file>")
        print("Example: python analyze_latency.py evaluation/results/load_tests/summary_20250128_153045.json")
        sys.exit(1)

    summary_file = Path(sys.argv[1])
    if not summary_file.exists():
        print(f"Error: File not found: {summary_file}")
        sys.exit(1)

    # Load and parse
    print(f"Loading results from: {summary_file}")
    summary = load_summary(summary_file)
    results = parse_results(summary)

    if not results:
        print("Error: No results found in summary file")
        sys.exit(1)

    # Print analysis
    print_table(results)
    print_detailed_analysis(results)

    # Save outputs
    output_dir = summary_file.parent
    save_outputs(results, output_dir)

    print()
    print("=" * 100)
    print("Analysis Complete")
    print("=" * 100)
    print()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nInterrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n\nError: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)

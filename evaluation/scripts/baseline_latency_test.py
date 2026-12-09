#!/usr/bin/env python3
"""
Baseline Latency Measurement Script for AgentMesh
Measures latency overhead introduced by the sidecar proxy.

Test Configurations:
1. Direct to MCP server (port 8080) - baseline, no sidecar
2. Through sidecar (port 9090) - with OPA policy enforcement

Runs 300 requests per configuration and calculates:
- P50, P95, P99 latencies
- Mean, min, max
- Overhead (absolute and percentage)

Usage:
    python evaluation/scripts/baseline_latency_test.py --host <POD_IP>
"""

import json
import socket
import time
import sys
import argparse
import statistics
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
from dataclasses import dataclass, field

SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
RESULTS_DIR = SCRIPT_DIR.parent / "results"

# Standard test request for latency measurement
TEST_REQUEST = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
        "name": "read_file",
        "arguments": {"path": "/home/user/document.txt"}
    }
}


@dataclass
class LatencyStats:
    """Latency statistics for a test run"""
    p50: float = 0.0
    p95: float = 0.0
    p99: float = 0.0
    mean: float = 0.0
    min: float = 0.0
    max: float = 0.0
    std: float = 0.0
    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    latencies: List[float] = field(default_factory=list)


def send_request(host: str, port: int, timeout: float = 5) -> float:
    """
    Send a single MCP request and measure latency.

    Returns:
        Latency in milliseconds, or -1 if request failed
    """
    start = time.time()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.send(json.dumps(TEST_REQUEST).encode())
        response = sock.recv(4096).decode()
        latency = (time.time() - start) * 1000
        sock.close()

        # Verify valid JSON response
        json.loads(response)
        return latency

    except Exception as e:
        print(f"    Request failed: {e}", file=sys.stderr)
        return -1


def calculate_percentiles(latencies: List[float]) -> LatencyStats:
    """Calculate latency statistics from raw latency measurements"""
    if not latencies:
        return LatencyStats()

    sorted_lat = sorted(latencies)
    n = len(sorted_lat)

    stats = LatencyStats()
    stats.latencies = latencies
    stats.total_requests = n
    stats.successful_requests = n

    # Calculate percentiles
    stats.p50 = round(sorted_lat[int(n * 0.50)], 2)
    stats.p95 = round(sorted_lat[int(n * 0.95)], 2) if n >= 20 else round(sorted_lat[-1], 2)
    stats.p99 = round(sorted_lat[int(n * 0.99)], 2) if n >= 100 else round(sorted_lat[-1], 2)

    # Calculate basic stats
    stats.max = round(max(sorted_lat), 2)
    stats.min = round(min(sorted_lat), 2)
    stats.mean = round(statistics.mean(sorted_lat), 2)
    stats.std = round(statistics.stdev(sorted_lat), 2) if n > 1 else 0.0

    return stats


def run_latency_test(host: str, port: int, num_requests: int, label: str) -> LatencyStats:
    """
    Run latency test with specified number of requests.

    Args:
        host: Target host (POD IP or localhost)
        port: Target port
        num_requests: Number of requests to send
        label: Human-readable label for this test

    Returns:
        LatencyStats object with calculated statistics
    """
    print(f"\n  Running {label} test ({num_requests} requests)...")
    print(f"    Target: {host}:{port}")

    latencies = []
    failed = 0

    # Progress indicators every 50 requests
    for i in range(num_requests):
        if (i + 1) % 50 == 0:
            print(f"    Progress: {i+1}/{num_requests} requests...")

        latency = send_request(host, port)
        if latency > 0:
            latencies.append(latency)
        else:
            failed += 1

    stats = calculate_percentiles(latencies)
    stats.failed_requests = failed
    stats.total_requests = num_requests

    print(f"    Completed: {stats.successful_requests} successful, {failed} failed")
    print(f"    P50: {stats.p50}ms, P95: {stats.p95}ms, P99: {stats.p99}ms")

    return stats


def calculate_overhead(baseline: LatencyStats, with_sidecar: LatencyStats) -> Dict[str, Any]:
    """Calculate overhead statistics"""

    overhead = {
        "p50_ms": round(with_sidecar.p50 - baseline.p50, 2),
        "p95_ms": round(with_sidecar.p95 - baseline.p95, 2),
        "p99_ms": round(with_sidecar.p99 - baseline.p99, 2),
        "mean_ms": round(with_sidecar.mean - baseline.mean, 2),
    }

    overhead_percentage = {
        "p50_pct": round((with_sidecar.p50 - baseline.p50) / baseline.p50 * 100, 2) if baseline.p50 > 0 else 0,
        "p95_pct": round((with_sidecar.p95 - baseline.p95) / baseline.p95 * 100, 2) if baseline.p95 > 0 else 0,
        "p99_pct": round((with_sidecar.p99 - baseline.p99) / baseline.p99 * 100, 2) if baseline.p99 > 0 else 0,
        "mean_pct": round((with_sidecar.mean - baseline.mean) / baseline.mean * 100, 2) if baseline.mean > 0 else 0,
    }

    return {
        "absolute": overhead,
        "percentage": overhead_percentage
    }


def main():
    parser = argparse.ArgumentParser(
        description="Baseline latency measurement for AgentMesh sidecar overhead"
    )
    parser.add_argument(
        "--host",
        required=True,
        help="Host IP address (POD IP for K8s deployment)"
    )
    parser.add_argument(
        "--direct-port",
        type=int,
        default=8080,
        help="Direct MCP server port (default: 8080)"
    )
    parser.add_argument(
        "--sidecar-port",
        type=int,
        default=9090,
        help="Sidecar proxy port (default: 9090)"
    )
    parser.add_argument(
        "--num-requests",
        type=int,
        default=300,
        help="Number of requests per test (default: 300)"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=RESULTS_DIR / "baseline_latency_comparison.json",
        help="Output JSON file path"
    )

    args = parser.parse_args()

    print("\n" + "=" * 80)
    print("AgentMesh: Baseline Latency Measurement")
    print("=" * 80)
    print(f"\nConfiguration:")
    print(f"  Host: {args.host}")
    print(f"  Direct port: {args.direct_port}")
    print(f"  Sidecar port: {args.sidecar_port}")
    print(f"  Requests per test: {args.num_requests}")

    # Test 1: Direct to MCP server (baseline)
    print("\n" + "-" * 80)
    print("[1/2] BASELINE TEST: Direct to MCP Server (No Sidecar)")
    print("-" * 80)
    baseline_stats = run_latency_test(
        args.host,
        args.direct_port,
        args.num_requests,
        "Baseline (direct)"
    )

    # Test 2: Through sidecar with OPA
    print("\n" + "-" * 80)
    print("[2/2] SIDECAR TEST: Through AgentMesh Sidecar (With OPA)")
    print("-" * 80)
    sidecar_stats = run_latency_test(
        args.host,
        args.sidecar_port,
        args.num_requests,
        "With sidecar"
    )

    # Calculate overhead
    overhead = calculate_overhead(baseline_stats, sidecar_stats)

    # Print summary
    print("\n" + "=" * 80)
    print("LATENCY COMPARISON SUMMARY")
    print("=" * 80)

    print(f"\n{'Metric':<20} {'Baseline (ms)':<18} {'With Sidecar (ms)':<18} {'Overhead (ms)':<15}")
    print("-" * 71)
    print(f"{'P50':<20} {baseline_stats.p50:<18} {sidecar_stats.p50:<18} {overhead['absolute']['p50_ms']:<15}")
    print(f"{'P95':<20} {baseline_stats.p95:<18} {sidecar_stats.p95:<18} {overhead['absolute']['p95_ms']:<15}")
    print(f"{'P99':<20} {baseline_stats.p99:<18} {sidecar_stats.p99:<18} {overhead['absolute']['p99_ms']:<15}")
    print(f"{'Mean':<20} {baseline_stats.mean:<18} {sidecar_stats.mean:<18} {overhead['absolute']['mean_ms']:<15}")
    print(f"{'Min':<20} {baseline_stats.min:<18} {sidecar_stats.min:<18} -")
    print(f"{'Max':<20} {baseline_stats.max:<18} {sidecar_stats.max:<18} -")
    print(f"{'Std Dev':<20} {baseline_stats.std:<18} {sidecar_stats.std:<18} -")

    print(f"\n{'Metric':<20} {'Overhead (%)':<15}")
    print("-" * 35)
    print(f"{'P50':<20} {overhead['percentage']['p50_pct']}%")
    print(f"{'P95':<20} {overhead['percentage']['p95_pct']}%")
    print(f"{'P99':<20} {overhead['percentage']['p99_pct']}%")
    print(f"{'Mean':<20} {overhead['percentage']['mean_pct']}%")

    print(f"\n--- Key Finding ---")
    print(f"AgentMesh sidecar adds ~{overhead['absolute']['p50_ms']}ms overhead at P50 ({overhead['percentage']['p50_pct']}%)")
    print(f"Success rate: Baseline {baseline_stats.successful_requests}/{baseline_stats.total_requests}, "
          f"Sidecar {sidecar_stats.successful_requests}/{sidecar_stats.total_requests}")

    # Prepare output JSON
    results = {
        "experiment": "Baseline Latency Comparison",
        "timestamp": datetime.now().isoformat(),
        "configuration": {
            "host": args.host,
            "direct_port": args.direct_port,
            "sidecar_port": args.sidecar_port,
            "num_requests": args.num_requests
        },
        "baseline_direct": {
            "p50_ms": baseline_stats.p50,
            "p95_ms": baseline_stats.p95,
            "p99_ms": baseline_stats.p99,
            "mean_ms": baseline_stats.mean,
            "min_ms": baseline_stats.min,
            "max_ms": baseline_stats.max,
            "std_ms": baseline_stats.std,
            "total_requests": baseline_stats.total_requests,
            "successful_requests": baseline_stats.successful_requests,
            "failed_requests": baseline_stats.failed_requests
        },
        "with_sidecar": {
            "p50_ms": sidecar_stats.p50,
            "p95_ms": sidecar_stats.p95,
            "p99_ms": sidecar_stats.p99,
            "mean_ms": sidecar_stats.mean,
            "min_ms": sidecar_stats.min,
            "max_ms": sidecar_stats.max,
            "std_ms": sidecar_stats.std,
            "total_requests": sidecar_stats.total_requests,
            "successful_requests": sidecar_stats.successful_requests,
            "failed_requests": sidecar_stats.failed_requests
        },
        "overhead": {
            "p50_ms": overhead['absolute']['p50_ms'],
            "p95_ms": overhead['absolute']['p95_ms'],
            "p99_ms": overhead['absolute']['p99_ms'],
            "mean_ms": overhead['absolute']['mean_ms'],
            "p50_percentage": overhead['percentage']['p50_pct'],
            "p95_percentage": overhead['percentage']['p95_pct'],
            "p99_percentage": overhead['percentage']['p99_pct'],
            "mean_percentage": overhead['percentage']['mean_pct']
        }
    }

    # Save results
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(args.output, 'w') as f:
        json.dump(results, f, indent=2)

    print(f"\nResults saved to: {args.output}")

    return results


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nTest interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n\nError: {e}", file=sys.stderr)
        sys.exit(1)

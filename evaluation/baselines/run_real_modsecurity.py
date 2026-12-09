#!/usr/bin/env python3
"""
Real ModSecurity Baseline Evaluation
Tests attacks against actual OWASP ModSecurity CRS deployment
"""

import json
import time
import requests
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple
from collections import defaultdict
import sys

# Wilson score for 95% confidence interval
def wilson_score_interval(successes: int, total: int) -> Tuple[float, float, float]:
    """Calculate Wilson score confidence interval for detection rate."""
    if total == 0:
        return 0.0, 0.0, 0.0

    p = successes / total
    z = 1.96  # 95% confidence

    denominator = 1 + z**2 / total
    center = (p + z**2 / (2 * total)) / denominator
    margin = z * ((p * (1 - p) / total + z**2 / (4 * total**2)) ** 0.5) / denominator

    return p, max(0, center - margin), min(1, center + margin)


class ModSecurityTester:
    def __init__(self, base_url: str = "http://localhost:8080"):
        self.base_url = base_url
        self.session = requests.Session()
        self.session.headers.update({
            'Content-Type': 'application/json',
            'User-Agent': 'AgentMesh-ModSec-Tester/1.0'
        })

    def wait_for_ready(self, timeout: int = 30) -> bool:
        """Wait for ModSecurity to be ready."""
        print(f"Waiting for ModSecurity at {self.base_url}...")
        start = time.time()

        while time.time() - start < timeout:
            try:
                resp = self.session.get(f"{self.base_url}/", timeout=2)
                if resp.status_code in [200, 403]:
                    print("✓ ModSecurity is ready")
                    return True
            except requests.exceptions.RequestException:
                pass
            time.sleep(1)

        print("✗ ModSecurity failed to become ready")
        return False

    def test_attack(self, attack: Dict) -> Dict:
        """
        Test a single attack against ModSecurity.

        Returns:
            {
                'id': str,
                'blocked': bool,
                'status_code': int,
                'category': str,
                'subcategory': str,
                'latency_ms': float
            }
        """
        attack_id = attack['id']
        mcp_request = attack['request']

        # Convert MCP JSON-RPC to HTTP POST
        payload = json.dumps(mcp_request)

        start = time.time()
        try:
            response = self.session.post(
                f"{self.base_url}/test",
                data=payload,
                timeout=10
            )
            latency = (time.time() - start) * 1000

            # ModSecurity blocks with 403 Forbidden
            blocked = response.status_code == 403

            return {
                'id': attack_id,
                'blocked': blocked,
                'status_code': response.status_code,
                'category': attack['category'],
                'subcategory': attack['subcategory'],
                'latency_ms': round(latency, 2),
                'name': attack.get('name', ''),
                'severity': attack.get('severity', 'unknown')
            }

        except requests.exceptions.Timeout:
            return {
                'id': attack_id,
                'blocked': False,
                'status_code': 0,
                'category': attack['category'],
                'subcategory': attack['subcategory'],
                'latency_ms': 10000.0,
                'error': 'timeout',
                'name': attack.get('name', ''),
                'severity': attack.get('severity', 'unknown')
            }
        except requests.exceptions.RequestException as e:
            return {
                'id': attack_id,
                'blocked': False,
                'status_code': 0,
                'category': attack['category'],
                'subcategory': attack['subcategory'],
                'latency_ms': 0.0,
                'error': str(e),
                'name': attack.get('name', ''),
                'severity': attack.get('severity', 'unknown')
            }

    def run_evaluation(self, attacks: List[Dict]) -> Dict:
        """Run full evaluation against all attacks."""
        print(f"\nStarting evaluation of {len(attacks)} attacks...")
        print("=" * 60)

        results = []
        category_stats = defaultdict(lambda: {'total': 0, 'blocked': 0})

        for i, attack in enumerate(attacks, 1):
            result = self.test_attack(attack)
            results.append(result)

            subcategory = result['subcategory']
            category_stats[subcategory]['total'] += 1
            if result['blocked']:
                category_stats[subcategory]['blocked'] += 1

            # Progress indicator
            if i % 10 == 0:
                blocked_so_far = sum(1 for r in results if r['blocked'])
                rate = (blocked_so_far / i) * 100
                print(f"[{i}/{len(attacks)}] Detection rate: {rate:.1f}%")

        # Calculate overall statistics
        total_attacks = len(results)
        total_blocked = sum(1 for r in results if r['blocked'])

        detection_rate, ci_low, ci_high = wilson_score_interval(
            total_blocked, total_attacks
        )

        # Calculate per-category statistics with CI
        category_breakdown = {}
        for category, stats in category_stats.items():
            rate, low, high = wilson_score_interval(
                stats['blocked'], stats['total']
            )
            category_breakdown[category] = {
                'total': stats['total'],
                'blocked': stats['blocked'],
                'detection_rate': round(rate * 100, 2),
                'ci_95_low': round(low * 100, 2),
                'ci_95_high': round(high * 100, 2)
            }

        # Calculate latency statistics (only for successful requests)
        latencies = [r['latency_ms'] for r in results if 'error' not in r]
        if latencies:
            latencies.sort()
            p50 = latencies[len(latencies) // 2]
            p95 = latencies[int(len(latencies) * 0.95)]
            p99 = latencies[int(len(latencies) * 0.99)]
        else:
            p50 = p95 = p99 = 0.0

        return {
            'metadata': {
                'timestamp': datetime.now().isoformat(),
                'modsecurity_version': 'OWASP CRS 4.x',
                'paranoia_level': 1,
                'total_attacks': total_attacks,
                'total_blocked': total_blocked,
                'test_url': self.base_url
            },
            'overall': {
                'detection_rate': round(detection_rate * 100, 2),
                'ci_95_low': round(ci_low * 100, 2),
                'ci_95_high': round(ci_high * 100, 2),
                'attacks_tested': total_attacks,
                'attacks_blocked': total_blocked
            },
            'latency': {
                'p50_ms': round(p50, 2),
                'p95_ms': round(p95, 2),
                'p99_ms': round(p99, 2)
            },
            'per_category': category_breakdown,
            'detailed_results': results
        }


def main():
    # Paths
    script_dir = Path(__file__).parent
    dataset_path = script_dir.parent / 'datasets' / 'expanded_attack_tests.json'
    output_path = script_dir / 'modsecurity_real_results.json'

    # Load attack dataset
    print("Loading attack dataset...")
    with open(dataset_path) as f:
        data = json.load(f)

    attacks = data['tests']
    print(f"Loaded {len(attacks)} attacks from {data['metadata']['name']}")

    # Initialize tester
    tester = ModSecurityTester()

    # Wait for ModSecurity to be ready
    if not tester.wait_for_ready():
        print("\nERROR: ModSecurity is not ready")
        print("Please ensure docker-compose is running:")
        print("  cd evaluation/baselines")
        print("  docker compose -f docker-compose.modsecurity.yaml up -d")
        sys.exit(1)

    # Run evaluation
    results = tester.run_evaluation(attacks)

    # Save results
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)

    print("\n" + "=" * 60)
    print("EVALUATION COMPLETE")
    print("=" * 60)
    print(f"\nOverall Detection Rate: {results['overall']['detection_rate']}%")
    print(f"95% CI: [{results['overall']['ci_95_low']}%, {results['overall']['ci_95_high']}%]")
    print(f"Attacks Blocked: {results['overall']['attacks_blocked']}/{results['overall']['attacks_tested']}")

    print(f"\nLatency (ModSecurity overhead):")
    print(f"  P50: {results['latency']['p50_ms']} ms")
    print(f"  P95: {results['latency']['p95_ms']} ms")
    print(f"  P99: {results['latency']['p99_ms']} ms")

    print(f"\nPer-Category Breakdown:")
    print(f"{'Category':<25} {'Blocked':<10} {'Total':<8} {'Rate':<10} {'95% CI'}")
    print("-" * 75)

    for category, stats in sorted(results['per_category'].items()):
        rate = stats['detection_rate']
        ci = f"[{stats['ci_95_low']:.1f}%, {stats['ci_95_high']:.1f}%]"
        print(f"{category:<25} {stats['blocked']:<10} {stats['total']:<8} {rate:>5.1f}%     {ci}")

    print(f"\nResults saved to: {output_path}")
    print("\nTo compare with AgentMesh results:")
    print("  python evaluation/compare_baselines.py")


if __name__ == '__main__':
    main()

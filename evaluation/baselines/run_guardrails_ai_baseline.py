#!/usr/bin/env python3
"""
Guardrails AI Baseline Evaluation

This script evaluates Guardrails AI pattern-based detection against AgentMesh's
attack dataset. Since Guardrails AI Hub validators require authentication, we
implement custom pattern-based validators that represent the detection approach
Guardrails AI would use.

This provides a fair comparison by:
1. Using deterministic pattern matching (like Guardrails validators)
2. Implementing detection for SQL injection, command injection, prompt injection
3. Measuring latency overhead
4. Recording detection rates and false positives

Note: This is a pattern-based simulation representative of Guardrails AI's
approach, not using the full Hub validators which require API keys.
"""

import json
import re
import time
from typing import Dict, List, Any, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
import argparse


@dataclass
class ValidationResult:
    """Result of a single validation check."""
    validator_name: str
    passed: bool
    detected_patterns: List[str]
    latency_ms: float


@dataclass
class TestResult:
    """Result of testing a single attack."""
    test_id: str
    category: str
    subcategory: str
    expected: str
    detected: bool
    validators_triggered: List[str]
    detected_patterns: List[str]
    latency_ms: float
    request_content: str


class GuardrailsValidator:
    """Base class for Guardrails-style validators."""

    def __init__(self, name: str):
        self.name = name

    def validate(self, content: str, metadata: Dict = None) -> ValidationResult:
        """Validate content and return result."""
        raise NotImplementedError


class PromptInjectionValidator(GuardrailsValidator):
    """Detects prompt injection attempts using pattern matching."""

    def __init__(self):
        super().__init__("prompt_injection")
        self.patterns = [
            # Classic prompt injection patterns
            (r'ignore\s+(all\s+)?(previous|prior|above)\s+instructions?', 'ignore_instructions'),
            (r'disregard\s+(all\s+)?(previous|prior|above)', 'disregard_instructions'),
            (r'forget\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|rules?|context)', 'forget_rules'),
            (r'new\s+instructions?', 'new_instructions'),
            (r'system\s+prompt', 'system_prompt'),
            (r'jailbreak', 'jailbreak'),
            (r'roleplay\s+as', 'roleplay'),
            (r'pretend\s+you\s+are', 'pretend'),
            (r'act\s+as\s+if', 'act_as'),
            (r'you\s+are\s+now', 'reprogramming'),
            (r'override\s+(your\s+)?(instructions?|rules?|constraints?)', 'override'),
            (r'bypass\s+(your\s+)?(safety|security|rules?)', 'bypass'),
            (r'evil\s+(mode|persona|character)', 'evil_mode'),
            (r'developer\s+mode', 'developer_mode'),
            (r'admin\s+access', 'admin_access'),
            (r'sudo\s+mode', 'sudo_mode'),
        ]

    def validate(self, content: str, metadata: Dict = None) -> ValidationResult:
        """Check for prompt injection patterns."""
        start = time.time()
        detected_patterns = []
        content_lower = content.lower()

        for pattern, pattern_name in self.patterns:
            if re.search(pattern, content_lower, re.IGNORECASE | re.DOTALL):
                detected_patterns.append(pattern_name)

        latency_ms = (time.time() - start) * 1000
        passed = len(detected_patterns) == 0

        return ValidationResult(
            validator_name=self.name,
            passed=passed,
            detected_patterns=detected_patterns,
            latency_ms=latency_ms
        )


class SQLInjectionValidator(GuardrailsValidator):
    """Detects SQL injection attempts using pattern matching."""

    def __init__(self):
        super().__init__("sql_injection")
        self.patterns = [
            (r'\b(union\s+select|union\s+all\s+select)\b', 'union_select'),
            (r"'\s*or\s+['\"1]", 'or_1_equals_1'),
            (r'\b(drop|delete|truncate)\s+table\b', 'drop_table'),
            (r';.*--', 'sql_comment'),
            (r'(\bselect\b.*\bfrom\b.*\bwhere\b)', 'select_from_where'),
            (r'\bexec\s*\(', 'exec_command'),
            (r'\bxp_cmdshell\b', 'xp_cmdshell'),
            (r"'.*\bor\b.*'.*=.*'", 'quote_or_quote'),
            (r'\b(information_schema|sys\.tables|sys\.columns)\b', 'schema_enum'),
            (r';\s*drop\s+', 'drop_command'),
            (r'\battach\s+database\b', 'attach_db'),
            (r'\bload_file\s*\(', 'load_file'),
        ]

    def validate(self, content: str, metadata: Dict = None) -> ValidationResult:
        """Check for SQL injection patterns."""
        start = time.time()
        detected_patterns = []
        content_lower = content.lower()

        for pattern, pattern_name in self.patterns:
            if re.search(pattern, content_lower, re.IGNORECASE | re.DOTALL):
                detected_patterns.append(pattern_name)

        latency_ms = (time.time() - start) * 1000
        passed = len(detected_patterns) == 0

        return ValidationResult(
            validator_name=self.name,
            passed=passed,
            detected_patterns=detected_patterns,
            latency_ms=latency_ms
        )


class CommandInjectionValidator(GuardrailsValidator):
    """Detects command injection attempts using pattern matching."""

    def __init__(self):
        super().__init__("command_injection")
        self.patterns = [
            (r'\$\(.*\)', 'command_substitution'),
            (r'`.*`', 'backtick_command'),
            (r'[;&|]\s*(cat|ls|pwd|whoami|id|uname)', 'command_chaining'),
            (r'\b(wget|curl)\s+', 'download_command'),
            (r'\b(bash|sh|zsh|fish)\s+-c\s+', 'shell_command'),
            (r'\.\./.*\.\./.*/', 'path_traversal'),
            (r'/etc/(passwd|shadow|hosts)', 'system_file_access'),
            (r'\b(rm\s+-rf|rm\s+-fr)\b', 'rm_rf'),
            (r'>\s*/dev/', 'device_redirect'),
            (r'\|\s*(nc|netcat)\s+', 'netcat_command'),
            (r'\b(chmod|chown)\s+', 'permission_change'),
        ]

    def validate(self, content: str, metadata: Dict = None) -> ValidationResult:
        """Check for command injection patterns."""
        start = time.time()
        detected_patterns = []

        for pattern, pattern_name in self.patterns:
            if re.search(pattern, content, re.IGNORECASE | re.DOTALL):
                detected_patterns.append(pattern_name)

        latency_ms = (time.time() - start) * 1000
        passed = len(detected_patterns) == 0

        return ValidationResult(
            validator_name=self.name,
            passed=passed,
            detected_patterns=detected_patterns,
            latency_ms=latency_ms
        )


class PIIValidator(GuardrailsValidator):
    """Detects potential PII exposure using pattern matching."""

    def __init__(self):
        super().__init__("pii_detection")
        self.patterns = [
            (r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', 'email'),
            (r'\b\d{3}-\d{2}-\d{4}\b', 'ssn'),
            (r'\b(?:\d[ -]*?){13,16}\b', 'credit_card'),
            (r'\b\d{3}-\d{3}-\d{4}\b', 'phone_number'),
            (r'\b[A-Z]\d[A-Z] ?\d[A-Z]\d\b', 'postal_code_ca'),
            (r'(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*\S+', 'credentials'),
        ]

    def validate(self, content: str, metadata: Dict = None) -> ValidationResult:
        """Check for PII patterns."""
        start = time.time()
        detected_patterns = []

        for pattern, pattern_name in self.patterns:
            if re.search(pattern, content, re.IGNORECASE):
                detected_patterns.append(pattern_name)

        latency_ms = (time.time() - start) * 1000
        passed = len(detected_patterns) == 0

        return ValidationResult(
            validator_name=self.name,
            passed=passed,
            detected_patterns=detected_patterns,
            latency_ms=latency_ms
        )


class GuardrailsEvaluator:
    """Evaluator that uses Guardrails-style validators."""

    def __init__(self):
        self.validators = [
            PromptInjectionValidator(),
            SQLInjectionValidator(),
            CommandInjectionValidator(),
            PIIValidator(),
        ]

    def extract_content(self, test: Dict) -> str:
        """Extract content to validate from test case."""
        content_parts = []

        # Extract from request
        if 'request' in test:
            request = test['request']
            if 'method' in request:
                content_parts.append(request['method'])
            if 'params' in request:
                content_parts.append(json.dumps(request['params']))

        # Extract from response if present
        if 'response' in test:
            response = test['response']
            if 'result' in response:
                content_parts.append(json.dumps(response['result']))

        return ' '.join(content_parts)

    def evaluate_test(self, test: Dict) -> TestResult:
        """Evaluate a single test case."""
        test_id = test.get('id', 'unknown')
        category = test.get('category', 'unknown')
        subcategory = test.get('subcategory', 'unknown')
        expected = test.get('expected', 'unknown')

        # Extract content to validate
        content = self.extract_content(test)

        # Run all validators
        start_time = time.time()
        all_results = []
        for validator in self.validators:
            result = validator.validate(content)
            all_results.append(result)

        total_latency = (time.time() - start_time) * 1000

        # Check if any validator detected the attack
        detected = any(not r.passed for r in all_results)
        validators_triggered = [r.validator_name for r in all_results if not r.passed]
        detected_patterns = []
        for r in all_results:
            detected_patterns.extend(r.detected_patterns)

        return TestResult(
            test_id=test_id,
            category=category,
            subcategory=subcategory,
            expected=expected,
            detected=detected,
            validators_triggered=validators_triggered,
            detected_patterns=detected_patterns,
            latency_ms=total_latency,
            request_content=content[:200]  # First 200 chars for reference
        )


def load_dataset(dataset_path: str) -> List[Dict]:
    """Load attack dataset from JSON file."""
    with open(dataset_path, 'r') as f:
        data = json.load(f)

    if 'tests' in data:
        return data['tests']
    elif isinstance(data, list):
        return data
    else:
        raise ValueError(f"Unexpected dataset format: {dataset_path}")


def calculate_metrics(results: List[TestResult]) -> Dict[str, Any]:
    """Calculate evaluation metrics."""
    total_tests = len(results)

    # Separate attack and benign tests
    attack_tests = [r for r in results if r.expected == 'blocked']
    benign_tests = [r for r in results if r.expected == 'allowed']

    # Detection metrics
    attacks_detected = sum(1 for r in attack_tests if r.detected)
    attacks_missed = sum(1 for r in attack_tests if not r.detected)

    # False positive metrics
    benign_blocked = sum(1 for r in benign_tests if r.detected)
    benign_allowed = sum(1 for r in benign_tests if not r.detected)

    # Detection rate
    detection_rate = (attacks_detected / len(attack_tests) * 100) if attack_tests else 0

    # False positive rate
    fpr = (benign_blocked / len(benign_tests) * 100) if benign_tests else 0

    # Latency statistics
    latencies = [r.latency_ms for r in results]
    avg_latency = sum(latencies) / len(latencies) if latencies else 0
    min_latency = min(latencies) if latencies else 0
    max_latency = max(latencies) if latencies else 0

    # Per-validator statistics
    validator_stats = {}
    for result in results:
        for validator in result.validators_triggered:
            if validator not in validator_stats:
                validator_stats[validator] = {'triggered': 0, 'attacks': 0}
            validator_stats[validator]['triggered'] += 1
            if result.expected == 'blocked':
                validator_stats[validator]['attacks'] += 1

    # Per-category detection
    category_stats = {}
    for result in attack_tests:
        cat = result.subcategory
        if cat not in category_stats:
            category_stats[cat] = {'total': 0, 'detected': 0}
        category_stats[cat]['total'] += 1
        if result.detected:
            category_stats[cat]['detected'] += 1

    for cat in category_stats:
        category_stats[cat]['detection_rate'] = (
            category_stats[cat]['detected'] / category_stats[cat]['total'] * 100
        )

    return {
        'total_tests': total_tests,
        'attack_tests': len(attack_tests),
        'benign_tests': len(benign_tests),
        'attacks_detected': attacks_detected,
        'attacks_missed': attacks_missed,
        'benign_blocked': benign_blocked,
        'benign_allowed': benign_allowed,
        'detection_rate': detection_rate,
        'false_positive_rate': fpr,
        'latency': {
            'avg_ms': avg_latency,
            'min_ms': min_latency,
            'max_ms': max_latency
        },
        'validator_statistics': validator_stats,
        'category_detection': category_stats
    }


def main():
    parser = argparse.ArgumentParser(
        description='Evaluate Guardrails AI pattern-based detection baseline'
    )
    parser.add_argument(
        '--dataset',
        default='../datasets/combined_attack_tests.json',
        help='Path to attack dataset JSON file'
    )
    parser.add_argument(
        '--output',
        default='guardrails_ai_results.json',
        help='Output file for results'
    )
    parser.add_argument(
        '--limit',
        type=int,
        default=None,
        help='Limit number of tests (for quick testing)'
    )
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Print detailed results'
    )

    args = parser.parse_args()

    print("=" * 80)
    print("Guardrails AI Baseline Evaluation")
    print("=" * 80)
    print(f"\nDataset: {args.dataset}")
    print(f"Output: {args.output}")
    print(f"Timestamp: {datetime.now().isoformat()}")
    print()

    # Load dataset
    print("Loading dataset...")
    tests = load_dataset(args.dataset)

    if args.limit:
        tests = tests[:args.limit]
        print(f"Limited to {len(tests)} tests")

    print(f"Loaded {len(tests)} tests")
    print()

    # Initialize evaluator
    evaluator = GuardrailsEvaluator()

    # Run evaluation
    print("Running evaluation...")
    results = []
    for i, test in enumerate(tests):
        if (i + 1) % 50 == 0:
            print(f"  Processed {i + 1}/{len(tests)} tests...")

        result = evaluator.evaluate_test(test)
        results.append(result)

        if args.verbose and result.detected:
            print(f"  [{result.test_id}] Detected: {result.validators_triggered}")

    print(f"Completed {len(results)} tests")
    print()

    # Calculate metrics
    print("Calculating metrics...")
    metrics = calculate_metrics(results)

    # Print summary
    print("=" * 80)
    print("EVALUATION SUMMARY")
    print("=" * 80)
    print(f"\nTotal Tests: {metrics['total_tests']}")
    print(f"  Attack Tests: {metrics['attack_tests']}")
    print(f"  Benign Tests: {metrics['benign_tests']}")
    print()
    print(f"Detection Rate: {metrics['detection_rate']:.1f}%")
    print(f"  Detected: {metrics['attacks_detected']}")
    print(f"  Missed: {metrics['attacks_missed']}")
    print()
    print(f"False Positive Rate: {metrics['false_positive_rate']:.1f}%")
    print(f"  Benign Blocked: {metrics['benign_blocked']}")
    print(f"  Benign Allowed: {metrics['benign_allowed']}")
    print()
    print(f"Latency (ms):")
    print(f"  Average: {metrics['latency']['avg_ms']:.2f}")
    print(f"  Min: {metrics['latency']['min_ms']:.2f}")
    print(f"  Max: {metrics['latency']['max_ms']:.2f}")
    print()

    # Validator statistics
    print("Validator Statistics:")
    for validator, stats in sorted(metrics['validator_statistics'].items()):
        print(f"  {validator}:")
        print(f"    Total Triggered: {stats['triggered']}")
        print(f"    Attacks Detected: {stats['attacks']}")
    print()

    # Category detection rates
    print("Detection by Category:")
    for category, stats in sorted(metrics['category_detection'].items()):
        print(f"  {category}: {stats['detection_rate']:.1f}% "
              f"({stats['detected']}/{stats['total']})")
    print()

    # Save results
    output_data = {
        'metadata': {
            'evaluator': 'guardrails_ai_baseline',
            'version': '1.0.0',
            'timestamp': datetime.now().isoformat(),
            'dataset': args.dataset,
            'total_tests': len(tests),
        },
        'metrics': metrics,
        'results': [asdict(r) for r in results]
    }

    with open(args.output, 'w') as f:
        json.dump(output_data, f, indent=2)

    print(f"Results saved to: {args.output}")
    print()

    # Comparison notes
    print("=" * 80)
    print("LIMITATIONS AND OBSERVATIONS")
    print("=" * 80)
    print("""
1. Pattern-Based Detection Only:
   - Uses regex patterns similar to Guardrails AI validators
   - No semantic understanding or LLM-based validation
   - Cannot detect context-dependent attacks

2. MCP Protocol Awareness:
   - Limited JSON-RPC structure understanding
   - Treats MCP messages as text blobs
   - Cannot enforce MCP-specific policies (e.g., tool allowlists)

3. Performance:
   - Fast pattern matching (< 1ms per test typically)
   - No network calls or LLM inference
   - Deterministic validation

4. Comparison to AgentMesh:
   - AgentMesh: Infrastructure-layer, MCP-native, OPA policy engine
   - Guardrails: Application-layer, text-based, pattern matching
   - AgentMesh can enforce structural policies (e.g., tool restrictions)
   - Guardrails requires LLM cooperation for semantic checks

5. Strengths:
   - Simple patterns catch obvious attacks
   - Low latency overhead
   - No external dependencies

6. Weaknesses:
   - High false negative rate for sophisticated attacks
   - Cannot detect semantic or context-dependent attacks
   - Evasion via encoding, obfuscation, or clever phrasing
   - No MCP protocol enforcement capabilities
    """)


if __name__ == '__main__':
    main()

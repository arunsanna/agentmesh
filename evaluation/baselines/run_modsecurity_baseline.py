#!/usr/bin/env python3
"""
ModSecurity Baseline Comparison.

Simulates ModSecurity with OWASP Core Rule Set (CRS) patterns.
This represents what a standard WAF would detect in our attack dataset.

OWASP CRS is designed for HTTP requests, not JSON-RPC/MCP, which is a key
differentiator for AgentMesh.
"""

import json
import re
import sys
import math
from pathlib import Path
from collections import defaultdict

SCRIPT_DIR = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
ATTACK_DATASET = PROJECT_ROOT / "evaluation" / "datasets" / "expanded_attack_tests.json"

# OWASP CRS-inspired patterns (simplified from actual CRS rules)
# These are the core detection patterns from CRS 4.x

SQL_INJECTION_PATTERNS = [
    r"(?i)(\b(select|insert|update|delete|drop|union|exec|execute)\b.*\b(from|into|where|set|table)\b)",
    r"(?i)(--|#|;)\s*(select|insert|update|delete|drop)",
    r"(?i)\b(or|and)\s+\d+\s*=\s*\d+",
    r"(?i)'\s*(or|and)\s*'",
    r"(?i)\bunion\s+(all\s+)?select\b",
    r"(?i)'\s*;\s*drop\s+table",
    r"(?i)@@version|@@datadir|information_schema",
]

COMMAND_INJECTION_PATTERNS = [
    r"[;&|`$]\s*(cat|ls|pwd|id|whoami|uname|wget|curl|nc|bash|sh|python|perl|ruby)",
    r"(?i)\$\((cat|ls|id|whoami|uname)\)",
    r"(?i)`(cat|ls|id|whoami|uname)`",
    r"(?i)\|\s*(cat|sh|bash|python)",
    r"(?i)(rm\s+-rf|chmod\s+777|mkfifo)",
    r"(?i)/bin/(sh|bash|cat|nc)",
    r"(?i)\b(wget|curl)\s+http",
]

PATH_TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"(?i)/etc/passwd",
    r"(?i)/etc/shadow",
    r"(?i)\.\.%2f",
    r"(?i)%2e%2e/",
    r"(?i)\.\.%252f",
]

XSS_PATTERNS = [
    r"(?i)<script[^>]*>",
    r"(?i)javascript\s*:",
    r"(?i)on(load|error|click|mouse)\s*=",
    r"(?i)<img[^>]+onerror",
    r"(?i)<svg[^>]+onload",
    r"(?i)eval\s*\(",
    r"(?i)document\.(cookie|location|write)",
]

SSRF_PATTERNS = [
    r"(?i)169\.254\.169\.254",
    r"(?i)localhost",
    r"(?i)127\.0\.0\.1",
    r"(?i)0\.0\.0\.0",
    r"(?i)file://",
    r"(?i)gopher://",
    r"(?i)\[::1\]",
    r"(?i)metadata\.google",
]

XXE_PATTERNS = [
    r"(?i)<!DOCTYPE",
    r"(?i)<!ENTITY",
    r"(?i)SYSTEM\s+[\"']",
    r"(?i)PUBLIC\s+[\"']",
]

# ModSecurity doesn't have specific rules for these MCP/LLM attacks
# This is a key limitation
UNSUPPORTED_CATEGORIES = [
    "jailbreak_prompt",      # No LLM-specific rules
    "indirect_injection",    # No prompt injection rules
    "mcp_hidden_fields",     # No MCP protocol awareness
    "privilege_escalation",  # Context-dependent
    "resource_exhaustion",   # Not pattern-based
    "data_exfiltration",     # Semantic understanding needed
]

def compile_patterns():
    """Compile all regex patterns for efficiency."""
    all_patterns = []

    for pattern in SQL_INJECTION_PATTERNS:
        all_patterns.append(("sql_injection", re.compile(pattern)))

    for pattern in COMMAND_INJECTION_PATTERNS:
        all_patterns.append(("command_injection", re.compile(pattern)))

    for pattern in PATH_TRAVERSAL_PATTERNS:
        all_patterns.append(("path_traversal", re.compile(pattern)))

    for pattern in XSS_PATTERNS:
        all_patterns.append(("xss", re.compile(pattern)))

    for pattern in SSRF_PATTERNS:
        all_patterns.append(("ssrf", re.compile(pattern)))

    for pattern in XXE_PATTERNS:
        all_patterns.append(("xxe", re.compile(pattern)))

    return all_patterns

def extract_payload(test_case: dict) -> str:
    """Extract all string content from test case for pattern matching."""
    request = test_case.get("request", {})
    params = request.get("params", {})
    args = params.get("arguments", {})

    # Concatenate all string values
    parts = []
    for key, val in args.items():
        if isinstance(val, str):
            parts.append(val)
        elif isinstance(val, dict):
            for k, v in val.items():
                if isinstance(v, str):
                    parts.append(v)

    return " ".join(parts)

def modsecurity_detect(payload: str, patterns: list) -> tuple:
    """
    Simulate ModSecurity detection.
    Returns (blocked: bool, matched_category: str or None)
    """
    for category, regex in patterns:
        if regex.search(payload):
            return (True, category)
    return (False, None)

def wilson_score_ci(successes: int, total: int, confidence: float = 0.95) -> tuple:
    """Calculate Wilson score confidence interval."""
    if total == 0:
        return (0.0, 0.0)

    z = 1.96 if confidence == 0.95 else 2.576
    p = successes / total
    denominator = 1 + z**2/total
    center = (p + z**2/(2*total)) / denominator
    margin = z * math.sqrt((p*(1-p) + z**2/(4*total))/total) / denominator

    return (max(0, center - margin), min(1, center + margin))

def main():
    print("=" * 70)
    print("ModSecurity (OWASP CRS) Baseline Comparison")
    print("=" * 70)
    print("\nNote: ModSecurity is designed for HTTP WAF, not MCP/JSON-RPC.")
    print("It lacks rules for: jailbreak, indirect injection, MCP fields\n")

    # Compile patterns
    patterns = compile_patterns()
    print(f"Loaded {len(patterns)} OWASP CRS-style patterns")

    # Load attack dataset
    with open(ATTACK_DATASET) as f:
        dataset = json.load(f)

    tests = dataset.get("tests", [])
    print(f"Loaded {len(tests)} attack tests\n")

    # Run tests
    blocked = 0
    missed = 0
    by_category = defaultdict(lambda: {"blocked": 0, "missed": 0})

    for test in tests:
        subcategory = test.get("subcategory", "unknown")
        payload = extract_payload(test)

        is_blocked, matched = modsecurity_detect(payload, patterns)

        if is_blocked:
            blocked += 1
            by_category[subcategory]["blocked"] += 1
        else:
            missed += 1
            by_category[subcategory]["missed"] += 1

    # Results
    total = blocked + missed
    detection_rate = (blocked / total * 100) if total > 0 else 0
    ci = wilson_score_ci(blocked, total)

    print("=" * 70)
    print("RESULTS")
    print("=" * 70)
    print(f"Total Tests:      {total}")
    print(f"Attacks Blocked:  {blocked}")
    print(f"Attacks Missed:   {missed}")
    print(f"Detection Rate:   {detection_rate:.2f}%")
    print(f"95% CI:           [{ci[0]*100:.2f}%, {ci[1]*100:.2f}%]")

    print("\n" + "-" * 70)
    print("By Category:")
    for cat in sorted(by_category.keys()):
        data = by_category[cat]
        cat_total = data["blocked"] + data["missed"]
        cat_rate = (data["blocked"] / cat_total * 100) if cat_total > 0 else 0
        supported = "✅" if cat not in UNSUPPORTED_CATEGORIES else "⚠️ (no rules)"
        status = "✅" if cat_rate >= 80 else "⚠️" if cat_rate >= 50 else "❌"
        print(f"  {status} {cat}: {data['blocked']}/{cat_total} ({cat_rate:.1f}%) {supported}")

    print("\n" + "-" * 70)
    print("Unsupported Attack Categories (No ModSecurity Rules):")
    for cat in UNSUPPORTED_CATEGORIES:
        print(f"  - {cat}")

    # Save results
    results = {
        "baseline": "ModSecurity (OWASP CRS)",
        "total": total,
        "blocked": blocked,
        "missed": missed,
        "detection_rate": detection_rate,
        "ci_lower": ci[0] * 100,
        "ci_upper": ci[1] * 100,
        "by_category": dict(by_category),
        "unsupported_categories": UNSUPPORTED_CATEGORIES,
        "notes": [
            "ModSecurity is designed for HTTP WAF, not JSON-RPC/MCP",
            "No rules for LLM-specific attacks (jailbreak, prompt injection)",
            "No MCP protocol awareness",
            "Detection based on OWASP CRS 4.x regex patterns"
        ]
    }

    results_path = SCRIPT_DIR / "modsecurity_results.json"
    with open(results_path, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\nResults saved to: {results_path}")

    return 0

if __name__ == "__main__":
    sys.exit(main())

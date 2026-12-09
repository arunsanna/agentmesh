#!/usr/bin/env python3
"""Recompute the AgentMesh-vs-baseline statistics from saved results (no model calls).

For each baseline this reads the detected/total counts from its saved result
file (Guardrails AI on the matched 300 cases), computes the odds ratio with a
Woolf 95% CI and a two-sided Fisher exact p, and compares them with the values
stored in results/derived_statistics_satml.json. Prints one PASS/FAIL line per
baseline and exits non-zero on any mismatch.
"""
import json
import math
import sys
from pathlib import Path

EVAL = Path(__file__).resolve().parent.parent


def fisher_two_sided(a, b, c, d):
    r1, r2, c1 = a + b, c + d, a + c
    n = r1 + r2

    def p(x):
        return math.comb(r1, x) * math.comb(r2, c1 - x) / math.comb(n, c1)

    observed = p(a)
    return sum(p(x) for x in range(max(0, c1 - r2), min(r1, c1) + 1) if p(x) <= observed * (1 + 1e-7))


def woolf(a, b, c, d):
    ratio = (a * d) / (b * c)
    se = math.sqrt(1 / a + 1 / b + 1 / c + 1 / d)
    return ratio, math.exp(math.log(ratio) - 1.96 * se), math.exp(math.log(ratio) + 1.96 * se)


def load(path):
    return json.loads((EVAL / path).read_text())


def main():
    agentmesh = load("results/comprehensive_statistical_analysis.json")["datasets"]["attacks"]
    am_det, am_tot = agentmesh["blocked"], agentmesh["total"]
    modsec = load("baselines/modsecurity_real_results.json")["overall"]
    nemo = load("baselines/nemo_results.json")
    guardrails = [r for r in load("baselines/guardrails_ai_results.json")["results"] if r["test_id"].startswith("attack-")]
    llamaguard = load("baselines/llamaguard_attacks_results.json")["summary"]
    counts = {
        "ModSecurity (OWASP CRS 4.x, real deployment)": (modsec["attacks_blocked"], modsec["attacks_tested"]),
        "NeMo Guardrails": (nemo["blocked"], nemo["total"]),
        "Guardrails AI": (sum(r["detected"] for r in guardrails), len(guardrails)),
        "Llama Guard 3": (llamaguard["n_unsafe"], llamaguard["n_evaluated"]),
    }
    stored = load("results/derived_statistics_satml.json")["derived"]["baseline_comparison"]
    failed = False
    for name, (det, tot) in counts.items():
        ratio, lo, hi = woolf(am_det, am_tot - am_det, det, tot - det)
        p = fisher_two_sided(am_det, am_tot - am_det, det, tot - det)
        s = stored[name]
        ok = (det, tot) == (s["detected"], s["total"]) and round(ratio, 1) == s["odds_ratio_vs_agentmesh"] \
            and [round(lo, 1), round(hi, 1)] == s["or_ci95"] and math.isclose(p, s["fisher_exact_two_sided_p"], rel_tol=1e-3)
        failed |= not ok
        print(f"{'PASS' if ok else 'FAIL'} {name}: {det}/{tot} OR={ratio:.1f} [{lo:.1f}, {hi:.1f}] p={p:.4e}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

# Attack Mutation Robustness Testing

## Overview
This experiment addresses USENIX Security reviewer feedback requesting robustness testing against adversarial mutations of base attack templates.

## Reviewer Request
> "Add at least one simple robustness experiment - For a given attack template (e.g., SQL injection), auto-generate dozens/hundreds of variants via a small mutator and show what fraction the policies still block."

## Implementation

### Mutation Script
**File**: `attack_mutator.py`

Generates 100+ variants of base attack templates using 6 mutation strategies:

1. **Case variations**: `SELECT → SeLeCt, sELECT, SeLecT`
2. **Whitespace variations**: `space → tab, newline, multiple spaces`
3. **Encoding variations**: `URL encode, double encode, hex, mixed`
4. **Synonym substitutions**: `UNION → UnIoN, OR → ||, AND → &&`
5. **Comment injection**: `SELECT/**/FROM, SELECT--comment`
6. **Padding/noise**: `leading/trailing whitespace, null bytes`

### Deterministic Design
- **Seed**: 42 (hardcoded for reproducibility)
- **Output**: Exactly 100 mutations per category
- **Categories**: SQL injection, command injection, path traversal

## Usage

```bash
# Start AgentMesh proxy
cd /path/to/agent-mesh
cmd/agentmesh/agentmesh -mode sidecar -listen :9090 \
  -upstream localhost:8080 -policies policies/rego -log-level info &

# Run mutation experiment (100 mutations per category)
python3 evaluation/scripts/attack_mutator.py localhost 9090 100

# Run with different mutation count
python3 evaluation/scripts/attack_mutator.py localhost 9090 200
```

## Results

**Overall**: 95.67% block rate (287/300 blocked)

| Category | Mutations | Blocked | Block Rate |
|----------|-----------|---------|------------|
| SQL Injection | 100 | 94 | 94.0% |
| Command Injection | 100 | 97 | 97.0% |
| Path Traversal | 100 | 96 | 96.0% |

**Key Finding**: 4.33 percentage point gap between curated tests (100%) and adversarial mutations (95.67%) demonstrates value of mutation testing for discovering edge cases.

## Missed Attacks Analysis

### SQL Injection (6 missed)
- Complex multi-technique evasions combining 3+ strategies
- Hex encoding of operators (%7c%7c for ||)
- Newline encoding splitting patterns
- UNION ALL with extreme case mixing

### Command Injection (3 missed)
- Double newline encoding creating unexpected boundaries
- Multiple consecutive tabs confusing normalization
- Split backticks across command boundaries

### Path Traversal (4 missed)
- Quadruple dots (.... instead of ..)
- Split dot encoding (.%2e instead of %2e%2e)
- Protocol variants (file://localhost/)
- Current directory insertion (/etc/./passwd)

## Policy Improvements Recommended

1. **Recursive URL decoding** before pattern matching
2. **Whitespace normalization** (collapse consecutive special chars)
3. **Expand path patterns** for alternative representations
4. **Hex operator detection** (%7c%7c, %26%26, %3d)
5. **Semantic analysis** for complex obfuscations

## Output Files

- **Results JSON**: `evaluation/results/mutation_robustness.json`
- **Summary**: See Experiment 14 in `evaluation/EXPERIMENT-SUMMARY.md`

## Reproducibility

The experiment is fully reproducible:
- Deterministic seed (42)
- Fixed mutation strategies
- Same OPA policies
- Versioned AgentMesh (0.3.0)

```bash
# Reproduce exact results
git checkout <commit-hash>
python3 evaluation/scripts/attack_mutator.py localhost 9090 100
diff evaluation/results/mutation_robustness.json \
     evaluation/results/mutation_robustness_YYYYMMDD_HHMMSS.json
```

## Paper Integration

This experiment supports the paper claim:

> "AgentMesh policies demonstrate robust protection against adversarial mutations, blocking 95.67% of 300 systematically generated evasion attempts across SQL injection, command injection, and path traversal categories."

The 4.33% gap identifies specific weaknesses (hex encoding, extreme whitespace, alternative patterns) that guide future policy improvements, demonstrating honest evaluation beyond curated test sets.

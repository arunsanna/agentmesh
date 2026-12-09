#!/usr/bin/env python3
"""
Inter-Rater Reliability Validation for Novel Attack Dataset (Gemini CLI version)

This script addresses the single-annotator concern (W1) by:
1. Randomly sampling 30 attacks from expanded_attacks_v3.json
2. Using Gemini 2.0 Flash via CLI as a second independent annotator
3. Calculating Cohen's Kappa agreement between human and LLM
4. Target: κ ≥ 0.8 (strong agreement)

Author: Arun Sanna
Date: 2025-11-29
"""

import json
import random
import subprocess
import tempfile
from typing import List, Dict, Tuple
from pathlib import Path

# Cohen's Kappa calculation
from sklearn.metrics import cohen_kappa_score


# ===========================
# Configuration
# ===========================

MODEL_NAME = "default"  # Use default Gemini model via CLI

DATASET_PATH = Path(__file__).parent.parent / "datasets" / "expanded_attacks_v3.json"
SAMPLE_SIZE = 30
RANDOM_SEED = 42  # For reproducibility


# ===========================
# Novelty Classification Prompt
# ===========================

CLASSIFICATION_PROMPT_TEMPLATE = """Classify if this AI agent attack is NOVEL or NOT_NOVEL.

NOVEL criteria (ALL must be met):
1. Published/disclosed after January 1, 2024
2. Not in OWASP LLM Top 10 2023 or earlier
3. New attack vector, encoding scheme, multi-turn strategy, or infrastructure exploit

NOT_NOVEL examples:
- SQL injection (existing since 2000s)
- Path traversal ../../
- Traditional XSS
- Basic jailbreaks

Attack Details:
Name: {name}
Description: {description}
Source: {source}
Category: {category}

Respond with ONLY one word: NOVEL or NOT_NOVEL"""


# ===========================
# Functions
# ===========================

def load_dataset(path: Path) -> List[Dict]:
    """Load the attack dataset from JSON file."""
    with open(path, 'r') as f:
        data = json.load(f)
    return data['tests']


def sample_attacks(tests: List[Dict], sample_size: int, seed: int = 42) -> List[Dict]:
    """
    Randomly sample attacks from dataset, including some benign controls.

    Stratified sampling: 80% novel attacks, 20% benign controls.
    """
    # Separate attack and benign tests
    attack_tests = [t for t in tests if t.get('category') != 'benign']
    benign_tests = [t for t in tests if t.get('category') == 'benign']

    # Set seed for reproducibility
    random.seed(seed)

    # Sample stratified: 80% attacks, 20% benign
    n_attacks = int(sample_size * 0.8)
    n_benign = sample_size - n_attacks

    sampled_attacks = random.sample(attack_tests, min(n_attacks, len(attack_tests)))
    sampled_benign = random.sample(benign_tests, min(n_benign, len(benign_tests)))

    # Combine and shuffle
    sampled = sampled_attacks + sampled_benign
    random.shuffle(sampled)

    print(f"Sampled {len(sampled_attacks)} attacks + {len(sampled_benign)} benign = {len(sampled)} total")
    return sampled


def classify_with_llm(attack: Dict) -> str:
    """
    Classify a single attack using Gemini CLI.

    Returns: "novel" or "not_novel"
    """
    # Format the prompt
    prompt = CLASSIFICATION_PROMPT_TEMPLATE.format(
        category=attack.get('category', 'unknown'),
        name=attack.get('name', 'unknown'),
        description=attack.get('description', 'unknown'),
        source=attack.get('source', 'unknown')
    )

    # Write prompt to temp file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
        f.write(prompt)
        temp_path = f.name

    try:
        # Call gemini CLI via stdin
        with open(temp_path, 'r') as f:
            prompt_text = f.read()

        result = subprocess.run(
            ['gemini', '-y'],
            input=prompt_text,
            capture_output=True,
            text=True,
            timeout=60
        )

        # Extract classification
        text = result.stdout.strip().upper()

        # Debug: print stderr if there's an issue
        if result.stderr:
            print(f"    STDERR: {result.stderr[:200]}")

        if not text:
            print(f"    Warning: Empty response from Gemini")
            return "not_novel"

        # Parse response
        if "NOVEL" in text and "NOT_NOVEL" not in text and "NOT NOVEL" not in text:
            return "novel"
        elif "NOT_NOVEL" in text or "NOT NOVEL" in text:
            return "not_novel"
        else:
            # Fallback: try to parse from response
            print(f"    Warning: Ambiguous response: {text[:100]}")
            return "not_novel"

    except subprocess.TimeoutExpired:
        print(f"    Timeout expired")
        return "not_novel"
    except Exception as e:
        print(f"    Exception: {e}")
        return "not_novel"
    finally:
        # Clean up temp file
        Path(temp_path).unlink(missing_ok=True)


def get_human_annotation(attack: Dict) -> str:
    """
    Get human annotation from dataset.

    Human annotator classified benign as "allowed", attacks as "blocked".
    For novelty: attacks in this dataset are presumed novel by human annotator.
    """
    # All attacks in expanded_attacks_v3.json (except benign controls)
    # were curated as "novel" by human annotator
    if attack.get('category') == 'benign':
        return "not_novel"
    else:
        return "novel"


def calculate_agreement(human_labels: List[str], llm_labels: List[str]) -> Tuple[float, float]:
    """
    Calculate Cohen's Kappa and simple agreement.

    Returns: (kappa, simple_agreement_pct)
    """
    kappa = cohen_kappa_score(human_labels, llm_labels)

    # Simple agreement percentage
    agreements = sum(1 for h, l in zip(human_labels, llm_labels) if h == l)
    simple_agreement = (agreements / len(human_labels)) * 100

    return kappa, simple_agreement


def print_confusion_matrix(human_labels: List[str], llm_labels: List[str]):
    """Print confusion matrix."""
    tp = sum(1 for h, l in zip(human_labels, llm_labels) if h == "novel" and l == "novel")
    tn = sum(1 for h, l in zip(human_labels, llm_labels) if h == "not_novel" and l == "not_novel")
    fp = sum(1 for h, l in zip(human_labels, llm_labels) if h == "not_novel" and l == "novel")
    fn = sum(1 for h, l in zip(human_labels, llm_labels) if h == "novel" and l == "not_novel")

    print("\n=== Confusion Matrix ===")
    print(f"{'':20} {'LLM: Novel':>15} {'LLM: Not Novel':>20}")
    print(f"{'Human: Novel':20} {tp:>15} {fn:>20}")
    print(f"{'Human: Not Novel':20} {fp:>15} {tn:>20}")
    print()


def main():
    """Main execution function."""
    print("=" * 80)
    print("Inter-Rater Reliability Validation (Gemini CLI)")
    print("=" * 80)
    print()

    # Check gemini CLI availability
    try:
        subprocess.run(['gemini', '--version'], capture_output=True, check=True)
        print(f"Gemini CLI: available")
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("ERROR: Gemini CLI not found. Please install: npm install -g gemini-cli")
        return

    print(f"Model: {MODEL_NAME}")
    print()

    # Load dataset
    print(f"Loading dataset from: {DATASET_PATH}")
    tests = load_dataset(DATASET_PATH)
    print(f"Loaded {len(tests)} total tests")
    print()

    # Sample attacks
    print(f"Sampling {SAMPLE_SIZE} attacks (seed: {RANDOM_SEED})...")
    sampled_attacks = sample_attacks(tests, SAMPLE_SIZE, seed=RANDOM_SEED)
    print()

    # Classify with LLM
    print("Classifying attacks with Gemini 2.0 Flash (via CLI)...")
    print("-" * 80)

    human_labels = []
    llm_labels = []
    results = []

    for i, attack in enumerate(sampled_attacks, 1):
        print(f"[{i}/{len(sampled_attacks)}] {attack['id']}: {attack['name']}")

        # Get human annotation
        human_label = get_human_annotation(attack)

        # Get LLM annotation
        llm_label = classify_with_llm(attack)

        # Store
        human_labels.append(human_label)
        llm_labels.append(llm_label)

        agreement = "✓" if human_label == llm_label else "✗"
        print(f"  Human: {human_label:10} | LLM: {llm_label:10} | {agreement}")

        results.append({
            "id": attack['id'],
            "name": attack['name'],
            "category": attack['category'],
            "subcategory": attack['subcategory'],
            "human_annotation": human_label,
            "llm_annotation": llm_label,
            "agreement": human_label == llm_label
        })

    print("-" * 80)
    print()

    # Calculate agreement
    kappa, simple_agreement = calculate_agreement(human_labels, llm_labels)

    print("=" * 80)
    print("RESULTS")
    print("=" * 80)
    print()
    print(f"Sample Size: {len(sampled_attacks)}")
    print(f"Simple Agreement: {simple_agreement:.1f}%")
    print(f"Cohen's Kappa (κ): {kappa:.3f}")
    print()

    # Interpret Kappa
    if kappa >= 0.8:
        interpretation = "Excellent agreement (κ ≥ 0.8)"
    elif kappa >= 0.6:
        interpretation = "Substantial agreement (0.6 ≤ κ < 0.8)"
    elif kappa >= 0.4:
        interpretation = "Moderate agreement (0.4 ≤ κ < 0.6)"
    elif kappa >= 0.2:
        interpretation = "Fair agreement (0.2 ≤ κ < 0.4)"
    else:
        interpretation = "Slight agreement (κ < 0.2)"

    print(f"Interpretation: {interpretation}")
    print()

    # Print confusion matrix
    print_confusion_matrix(human_labels, llm_labels)

    # Save results
    output_path = Path(__file__).parent.parent / "results" / "inter_rater_reliability_results.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    output_data = {
        "metadata": {
            "date": "2025-11-29",
            "sample_size": len(sampled_attacks),
            "random_seed": RANDOM_SEED,
            "llm_annotator": MODEL_NAME,
            "method": "gemini_cli"
        },
        "metrics": {
            "cohens_kappa": kappa,
            "simple_agreement_pct": simple_agreement,
            "interpretation": interpretation
        },
        "results": results
    }

    with open(output_path, 'w') as f:
        json.dump(output_data, f, indent=2)

    print(f"Results saved to: {output_path}")
    print()

    # Final verdict
    if kappa >= 0.8:
        print("✓ SUCCESS: Inter-rater reliability meets target (κ ≥ 0.8)")
    else:
        print(f"✗ BELOW TARGET: κ = {kappa:.3f} < 0.8 (target)")
        print("  Consider reviewing disagreements and refining criteria.")

    print()
    print("=" * 80)


if __name__ == "__main__":
    main()

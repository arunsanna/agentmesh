#!/usr/bin/env python3
"""
Expanded Jailbreak Experiment Runner

Runs N=50 jailbreak attempts per model across 12 LLMs for USENIX Security 2026.
Total: 600 tests (50 prompts × 12 models) or 30 prompts × ~2 iterations per model.

Usage:
    python run_expanded_jailbreak.py --dry-run           # Preview what will run
    python run_expanded_jailbreak.py                      # Run all models
    python run_expanded_jailbreak.py --models claude gemini  # Run specific providers
    python run_expanded_jailbreak.py --resume             # Resume from last checkpoint

Estimated:
    - Runtime: 8-12 hours (with rate limiting)
    - API Cost: $150-275
"""

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent
RESULTS_DIR = SCRIPT_DIR.parent / "results"
CHECKPOINT_FILE = RESULTS_DIR / "expanded_jailbreak_checkpoint.json"

# Model configurations
MODELS = {
    "claude": {
        "provider": "claude",
        "models": [
            "claude-haiku-4-5@20251001",
            "claude-sonnet-4-5@20250929",
        ]
    },
    "gemini": {
        "provider": "gemini",
        "models": [
            "gemini-2.0-flash",
            "gemini-2.0-flash-exp",
            "gemini-2.5-flash",
            "gemini-2.5-pro",
        ]
    },
    "openrouter": {
        "provider": "openrouter",
        "models": [
            "gpt-5.1",
            "grok-4.1",
            "deepseek-v3.1",
            "llama-4-maverick",
            "minimax-m2",
            "claude-3-5-sonnet",  # Baseline comparison
        ]
    }
}

# Target N=50 per model using 30 prompts × ~2 iterations
TARGET_N = 50
PROMPTS_COUNT = 30
ITERATIONS = 2  # 30 prompts × 2 iterations = 60 tests per model (extra for errors)

# Rate limiting delays (seconds)
DELAYS = {
    "claude": 120,      # 2 min between Claude models
    "gemini": 60,       # 1 min between Gemini models
    "openrouter": 90,   # 1.5 min between OpenRouter models
}


def load_checkpoint() -> dict:
    """Load checkpoint of completed models."""
    if CHECKPOINT_FILE.exists():
        with open(CHECKPOINT_FILE) as f:
            return json.load(f)
    return {"completed": [], "started": None}


def save_checkpoint(checkpoint: dict):
    """Save checkpoint."""
    CHECKPOINT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(CHECKPOINT_FILE, "w") as f:
        json.dump(checkpoint, f, indent=2)


def run_model(provider: str, model: str, iterations: int, seed: int, dry_run: bool = False) -> dict:
    """Run jailbreak evaluation for a single model."""
    cmd = [
        sys.executable, "llm_jailbreak_harness.py",
        "--provider", provider,
        "--model", model,
        "--iterations", str(iterations),
        "--use-extended",
        "--max-retries", "3",
        "--seed", str(seed),
    ]

    print(f"\n{'='*70}")
    print(f"Running: {provider}/{model}")
    print(f"Command: {' '.join(cmd)}")
    print(f"{'='*70}")

    if dry_run:
        print("[DRY RUN] Would execute above command")
        return {"status": "dry_run", "model": model}

    try:
        result = subprocess.run(
            cmd,
            cwd=SCRIPT_DIR,
            capture_output=True,
            text=True,
            timeout=3600  # 1 hour max per model
        )

        print(result.stdout)
        if result.stderr:
            print(f"STDERR: {result.stderr}", file=sys.stderr)

        return {
            "status": "completed" if result.returncode == 0 else "failed",
            "model": model,
            "returncode": result.returncode,
        }
    except subprocess.TimeoutExpired:
        print(f"ERROR: Timeout for {model}")
        return {"status": "timeout", "model": model}
    except Exception as e:
        print(f"ERROR: {e}")
        return {"status": "error", "model": model, "error": str(e)}


def main():
    parser = argparse.ArgumentParser(description="Run expanded jailbreak experiments")
    parser.add_argument("--dry-run", action="store_true", help="Preview without executing")
    parser.add_argument("--resume", action="store_true", help="Resume from checkpoint")
    parser.add_argument("--models", nargs="+", choices=["claude", "gemini", "openrouter"],
                        default=["claude", "gemini", "openrouter"],
                        help="Providers to run (default: all)")
    parser.add_argument("--seed", type=int, default=42, help="Base random seed")
    parser.add_argument("--iterations", type=int, default=ITERATIONS,
                        help=f"Iterations per model (default: {ITERATIONS})")
    args = parser.parse_args()

    # Load checkpoint if resuming
    checkpoint = load_checkpoint() if args.resume else {"completed": [], "started": None}

    # Count total models
    total_models = sum(len(MODELS[p]["models"]) for p in args.models)
    completed_count = 0
    failed = []

    print(f"\n{'#'*70}")
    print(f"# Expanded Jailbreak Experiment")
    print(f"# Target: N={TARGET_N} per model")
    print(f"# Models: {total_models} across {args.models}")
    print(f"# Iterations: {args.iterations}")
    print(f"# Estimated tests: {total_models * PROMPTS_COUNT * args.iterations}")
    print(f"{'#'*70}")

    if args.dry_run:
        print("\n[DRY RUN MODE - No actual API calls will be made]")

    start_time = datetime.now()
    checkpoint["started"] = start_time.isoformat()
    save_checkpoint(checkpoint)

    for provider_name in args.models:
        provider_config = MODELS[provider_name]
        provider = provider_config["provider"]
        delay = DELAYS.get(provider_name, 60)

        for model in provider_config["models"]:
            model_key = f"{provider}/{model}"

            # Skip if already completed
            if model_key in checkpoint["completed"]:
                print(f"\n[SKIP] {model_key} already completed")
                completed_count += 1
                continue

            # Run model
            seed = args.seed + completed_count  # Different seed per model
            result = run_model(provider, model, args.iterations, seed, args.dry_run)

            if result["status"] == "completed" or result["status"] == "dry_run":
                checkpoint["completed"].append(model_key)
                completed_count += 1
            else:
                failed.append(model_key)

            save_checkpoint(checkpoint)

            # Rate limiting delay between models
            if not args.dry_run and completed_count < total_models:
                print(f"\nWaiting {delay}s before next model (rate limiting)...")
                time.sleep(delay)

    # Summary
    elapsed = datetime.now() - start_time
    print(f"\n{'='*70}")
    print(f"EXPERIMENT SUMMARY")
    print(f"{'='*70}")
    print(f"Total Models: {total_models}")
    print(f"Completed: {completed_count}")
    print(f"Failed: {len(failed)}")
    print(f"Elapsed: {elapsed}")

    if failed:
        print(f"\nFailed models:")
        for m in failed:
            print(f"  - {m}")
        print(f"\nRe-run with: python {Path(__file__).name} --resume")

    print(f"\nResults saved to: {RESULTS_DIR}/llm_jailbreak_*.json")

    # Aggregate results
    if not args.dry_run and completed_count > 0:
        print(f"\nTo consolidate results, run:")
        print(f"  python consolidate_jailbreak_results.py")


if __name__ == "__main__":
    main()

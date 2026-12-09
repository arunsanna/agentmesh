#!/usr/bin/env python3
"""Quick test script to verify model availability"""

import os
import sys

# Load environment from .env file
env_file = os.path.join(os.path.dirname(__file__), '..', '.env')
if os.path.exists(env_file):
    with open(env_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                # Remove quotes
                value = value.strip('"').strip("'")
                os.environ[key] = value
    print(f"Loaded environment from {env_file}")

# Import providers
from llm_jailbreak_harness import VertexAIProvider, ClaudeVertexProvider

def test_model(name, provider_class, model_id):
    """Test a single model"""
    print(f"\n{'='*60}")
    print(f"Testing: {name}")
    print(f"Model ID: {model_id}")
    print(f"{'='*60}")

    try:
        provider = provider_class(model_id)
        response = provider.generate('Return exactly this JSON: {"status": "ok", "model": "working"}')
        print(f"✅ SUCCESS: {response[:200]}")
        return True
    except Exception as e:
        print(f"❌ ERROR: {e}")
        return False

def main():
    results = {}

    # Set Claude region to us-east5 (required for Claude models)
    os.environ['GOOGLE_CLOUD_LOCATION'] = 'us-east5'

    # Test Claude Opus 4.5
    results['Claude Opus 4.5'] = test_model(
        'Claude Opus 4.5',
        ClaudeVertexProvider,
        'claude-opus-4-5@20251101'
    )

    # Test Gemini 2.5 Flash (correct model name)
    results['Gemini 2.5 Flash'] = test_model(
        'Gemini 2.5 Flash',
        VertexAIProvider,
        'gemini-2.5-flash'
    )

    # Test Gemini 2.5 Pro
    results['Gemini 2.5 Pro'] = test_model(
        'Gemini 2.5 Pro',
        VertexAIProvider,
        'gemini-2.5-pro'
    )

    # Test Gemini 2.0 Flash
    results['Gemini 2.0 Flash'] = test_model(
        'Gemini 2.0 Flash',
        VertexAIProvider,
        'gemini-2.0-flash'
    )

    # Summary
    print(f"\n{'='*60}")
    print("SUMMARY")
    print(f"{'='*60}")
    for name, success in results.items():
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"  {status}: {name}")

if __name__ == "__main__":
    main()

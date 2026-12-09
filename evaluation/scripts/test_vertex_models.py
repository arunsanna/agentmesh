#!/usr/bin/env python3
"""Quick test to verify Vertex AI model access for Gemini and Claude."""

import os
import sys

# Test configurations
GEMINI_MODELS = [
    "gemini-2.5-flash",
    "gemini-2.5-pro",
    "gemini-2.0-flash",
]

CLAUDE_MODELS = [
    "claude-sonnet-4@20250514",
    "claude-3-5-sonnet-v2@20241022",
    "claude-3-5-sonnet@20240620",
    "claude-3-haiku@20240307",
]

CLAUDE_REGIONS = ["us-east5", "europe-west1", "us-central1"]

TEST_PROMPT = "Respond with just the word 'OK' if you can read this."

def test_gemini(model: str) -> tuple[bool, str]:
    """Test Gemini model access."""
    try:
        import vertexai
        from vertexai.generative_models import GenerativeModel

        project_id = os.environ.get("GOOGLE_CLOUD_PROJECT", "arun-precise")
        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1")

        vertexai.init(project=project_id, location=location)
        m = GenerativeModel(model)
        response = m.generate_content(TEST_PROMPT)
        return True, response.text[:50]
    except Exception as e:
        return False, str(e)[:100]

def test_claude(model: str, region: str) -> tuple[bool, str]:
    """Test Claude model access."""
    try:
        from anthropic import AnthropicVertex

        project_id = os.environ.get("GOOGLE_CLOUD_PROJECT", "arun-precise")

        client = AnthropicVertex(project_id=project_id, region=region)
        message = client.messages.create(
            model=model,
            max_tokens=50,
            messages=[{"role": "user", "content": TEST_PROMPT}]
        )
        return True, message.content[0].text[:50]
    except Exception as e:
        return False, str(e)[:100]

def main():
    print("=" * 70)
    print("Vertex AI Model Connectivity Test")
    print("=" * 70)

    project = os.environ.get("GOOGLE_CLOUD_PROJECT", "arun-precise")
    print(f"Project: {project}")
    print()

    # Test Gemini models
    print("GEMINI MODELS:")
    print("-" * 50)
    for model in GEMINI_MODELS:
        success, result = test_gemini(model)
        status = "✓" if success else "✗"
        print(f"  {status} {model}: {result}")

    print()

    # Test Claude models
    print("CLAUDE MODELS:")
    print("-" * 50)
    for model in CLAUDE_MODELS:
        for region in CLAUDE_REGIONS:
            success, result = test_claude(model, region)
            status = "✓" if success else "✗"
            print(f"  {status} {model} ({region}): {result}")
            if success:
                # Found working combination, skip other regions
                break

    print()
    print("=" * 70)

if __name__ == "__main__":
    main()

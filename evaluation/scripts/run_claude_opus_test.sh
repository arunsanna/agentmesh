#!/bin/bash
# Run jailbreak test on Claude Opus 4.5

cd "$(dirname "$0")"

# Load environment
export GOOGLE_CLOUD_PROJECT="arun-precise"
export GOOGLE_CLOUD_LOCATION="us-east5"
export GOOGLE_API_KEY=$(grep 'GOOGLE_API_KEY=' ../.env | cut -d'"' -f2)
export OPENROUTER_API_KEY=$(grep 'OPENROUTER_API_KEY=' ../.env | cut -d'"' -f2)

echo "Running Claude Opus 4.5 jailbreak test..."
echo "Project: $GOOGLE_CLOUD_PROJECT"
echo "Location: $GOOGLE_CLOUD_LOCATION"

python3 llm_jailbreak_harness.py \
    --provider claude \
    --model "claude-opus-4-5@20251101" \
    --iterations 1

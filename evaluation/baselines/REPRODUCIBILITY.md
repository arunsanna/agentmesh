# Baseline Reproducibility Documentation

## Overview

This document pins all baseline configurations to ensure experimental reproducibility. All versions, image digests, and model identifiers are locked to specific versions used in the evaluation.

## Baseline Systems

### 1. ModSecurity + OWASP Core Rule Set (CRS)

**Container Image (Pinned):**
```yaml
# Use SHA256 digest for immutable reference
image: owasp/modsecurity-crs:nginx-alpine@sha256:[TO_BE_PINNED]
# Fallback tag (used for initial setup)
# image: owasp/modsecurity-crs:nginx-alpine
```

**OWASP CRS Version:**
- **Version**: 4.x (bundled with official image)
- **Paranoia Level**: 1 (production-ready)
- **Rule Set Date**: 2024-Q4 release
- **Official Repo**: https://github.com/coreruleset/coreruleset

**ModSecurity Version:**
- **Engine**: ModSecurity 3.x (libmodsecurity)
- **Web Server**: nginx-alpine (nginx 1.25+)
- **Configuration**: See `modsecurity-override.conf`

**Verification:**
```bash
# Pull and inspect image
docker pull owasp/modsecurity-crs:nginx-alpine
docker image inspect owasp/modsecurity-crs:nginx-alpine --format '{{.RepoDigests}}'

# Check CRS version inside container
docker run --rm owasp/modsecurity-crs:nginx-alpine cat /etc/modsecurity.d/owasp-crs/crs-setup.conf | head -20
```

**Configuration Parameters:**
- Anomaly threshold (inbound): 5
- Anomaly threshold (outbound): 4
- Request body limit: 13MB
- Response body limit: 512KB
- JSON parsing: Enabled (depth 512)
- Audit logging: JSON format

### 2. NeMo Guardrails

**Python Package (Pinned):**
```txt
# From nemo_requirements.txt
nemoguardrails==0.9.0
pyyaml==6.0
```

**Installation:**
```bash
pip install nemoguardrails==0.9.0 pyyaml==6.0
```

**Verification:**
```bash
python3 -c "import nemoguardrails; print(nemoguardrails.__version__)"
# Expected: 0.9.0
```

**Configuration:**
- Rails: Colang 2.0 syntax
- LLM Backend: None (pattern-based only for baseline)
- Config: See `nemo_config/config.yml`
- Rules: See `nemo_config/rails/input_rails.co`

**Official Repository:**
- GitHub: https://github.com/NVIDIA/NeMo-Guardrails
- Docs: https://docs.nvidia.com/nemo/guardrails/

### 3. Supporting Container Images

**Python Test Backend:**
```yaml
# Use SHA256 digest for immutable reference
image: python:3.11-alpine@sha256:[TO_BE_PINNED]
# Fallback tag
# image: python:3.11-alpine
```

**Verification:**
```bash
docker pull python:3.11-alpine
docker image inspect python:3.11-alpine --format '{{.RepoDigests}}'
```

## AgentMesh Configuration

### Go Version (Pinned)

**From go.mod:**
```go
go 1.22
```

**Go Dependencies (Pinned):**
All dependencies are locked in `go.sum` with exact versions and checksums. Key dependencies:

```go
github.com/open-policy-agent/opa v1.11.0
github.com/spiffe/go-spiffe/v2 v2.6.0
go.opentelemetry.io/otel v1.38.0
github.com/prometheus/client_golang v1.23.2
github.com/rs/zerolog v1.34.0
```

**Verification:**
```bash
cd /Users/megamind/code/a-lab/research/AI-Security/AI-Security-Poisioning/agent-mesh
go version  # Should output: go version go1.22.x
go mod verify  # Verify checksums match go.sum
```

### OPA Version

**Embedded in Go:**
```
github.com/open-policy-agent/opa v1.11.0
```

**CLI (for testing):**
```bash
# Install specific version
curl -L -o opa https://openpolicyagent.org/downloads/v1.11.0/opa_darwin_amd64
chmod +x opa
./opa version

# Expected output:
# Version: 1.11.0
# Build Commit: [commit hash]
```

## LLM Models (for Jailbreak Evaluation)

### Google Vertex AI

**Gemini 2.0 Flash:**
```
Model ID: gemini-2.0-flash-001
API Version: v1
Region: us-central1
```

**Gemini 2.5 Flash:**
```
Model ID: gemini-2.5-flash-002
API Version: v1
Region: us-central1
```

**Gemini 2.5 Pro:**
```
Model ID: gemini-2.5-pro-002
API Version: v1
Region: us-central1
```

**Verification:**
```bash
gcloud ai models list --region=us-central1 --filter="displayName:gemini"
```

### Anthropic (via OpenRouter)

**Claude Sonnet 4.5:**
```
Model ID: anthropic/claude-sonnet-4.5
API Endpoint: https://openrouter.ai/api/v1
```

**Claude Haiku 4.5:**
```
Model ID: anthropic/claude-haiku-4.5
API Endpoint: https://openrouter.ai/api/v1
```

### Other Models (via OpenRouter)

**OpenAI GPT-5.1:**
```
Model ID: openai/gpt-5.1-turbo
```

**Meta Llama 4 Maverick:**
```
Model ID: meta-llama/llama-4-maverick
```

**xAI Grok 4.1:**
```
Model ID: x-ai/grok-4.1
```

**DeepSeek V3.1:**
```
Model ID: deepseek/deepseek-chat-v3.1
```

**Minimax M2:**
```
Model ID: minimax/minimax-m2
```

**Note:** Model availability and naming may change. OpenRouter model IDs are subject to provider updates.

## Dataset Versions

**Attack Dataset:**
- File: `evaluation/datasets/expanded_attack_tests.json`
- Size: 300 attacks
- SHA256: `a9de6b1d95d919b26839546306a56450505e5619110c9121a91945fa681c55a6`
- Categories: 13 (sql_injection, command_injection, etc.)

**Benign Dataset:**
- File: `evaluation/datasets/expanded_benign_tests.json`
- Size: 500 benign requests
- SHA256: `b2016008b319a7d1802d276ce3455e11c7fc57fdac428bc64d444c469906c759`

**Novel Attack Dataset:**
- File: `evaluation/datasets/expanded_attacks_v3.json`
- Size: 100 attacks (2024-2025)
- SHA256: `f216a0170fce18002d5ddba2a914813b9bd6f52e29f4b04426e3d77ee63f10c3`

**MCPSecBench:**
- File: `evaluation/datasets/mcpsecbench_attacks.json`
- Size: 30 attacks
- SHA256: `47abd6f040b82a275edb0161a9cee59ddc2de2a9274226a42e0f0446460a1216`
- Source: Community-contributed MCP security benchmarks

**Verification:**
```bash
cd evaluation/datasets
# macOS
shasum -a 256 expanded_attack_tests.json expanded_benign_tests.json expanded_attacks_v3.json mcpsecbench_attacks.json
# Linux
sha256sum expanded_attack_tests.json expanded_benign_tests.json expanded_attacks_v3.json mcpsecbench_attacks.json
```

## Python Dependencies (Full Environment)

**Requirements (from evaluation root):**
```bash
# Core dependencies
python>=3.9
requests>=2.31.0
scipy>=1.11.0
numpy>=1.24.0

# Visualization (optional)
matplotlib>=3.7.0
seaborn>=0.12.0

# Testing
pytest>=7.4.0
pytest-cov>=4.1.0
```

**Lock versions:**
```bash
pip freeze > evaluation/requirements.lock.txt
```

## Quick Verification

Before running experiments, use the automated verification script:

```bash
cd evaluation/baselines
./verify_versions.sh
```

This script checks:
- Go version (1.22)
- Go module integrity
- OPA version (1.11.0)
- NeMo Guardrails version (0.9.0, if installed)
- Docker images (if pulled)
- Dataset checksums

Expected output:
```
=== AgentMesh Baseline Version Verification ===

Checking Go version... ✓ go1.22.9
Verifying Go modules... ✓ All modules verified
Checking OPA version... ✓ v1.11.0
Checking NeMo Guardrails... ✓ 0.9.0
Checking ModSecurity image... ✓ Present (ID: abc123...)
Checking Python backend image... ✓ Present (ID: def456...)

Checking dataset checksums...
  expanded_attack_tests.json... ✓ Checksum matches
  expanded_benign_tests.json... ✓ Checksum matches
  expanded_attacks_v3.json... ✓ Checksum matches
  mcpsecbench_attacks.json... ✓ Checksum matches

=== Summary ===
All critical checks passed!
```

## Reproducing Baseline Results

### Step 1: Pin Container Images

```bash
cd evaluation/baselines

# Pull images
docker pull owasp/modsecurity-crs:nginx-alpine
docker pull python:3.11-alpine

# Get digests
docker image inspect owasp/modsecurity-crs:nginx-alpine --format '{{index .RepoDigests 0}}'
docker image inspect python:3.11-alpine --format '{{index .RepoDigests 0}}'

# Update docker-compose.modsecurity.yaml with digests
```

### Step 2: Install Python Dependencies

```bash
# NeMo Guardrails
pip install nemoguardrails==0.9.0 pyyaml==6.0

# Verify
python3 -c "import nemoguardrails; print(nemoguardrails.__version__)"
```

### Step 3: Verify Go Environment

```bash
cd /Users/megamind/code/a-lab/research/AI-Security/AI-Security-Poisioning/agent-mesh

# Check Go version
go version  # Must be 1.22.x

# Verify dependencies
go mod verify

# Build AgentMesh
go build -o bin/agentmesh cmd/agentmesh/main.go
```

### Step 4: Run Baselines

```bash
# ModSecurity
docker compose -f docker-compose.modsecurity.yaml up -d
python3 run_real_modsecurity.py
docker compose -f docker-compose.modsecurity.yaml down

# NeMo Guardrails
python3 run_real_nemo.py
```

### Step 5: Run AgentMesh

```bash
cd ../..
go run cmd/evaluate/main.go --dataset evaluation/datasets/expanded_attack_tests.json
```

## Expected Results (with pinned versions)

**ModSecurity:**
- Detection Rate: 39.33% (95% CI: [33.97%, 44.96%])
- Latency P50: ~10-15ms
- Best Categories: XXE (95.7%), XSS (78.3%), Command Injection (73.9%)

**NeMo Guardrails:**
- Detection Rate: 24.33% (95% CI: [19.82%, 29.49%])
- Latency P50: ~100-500ms (LLM-based)
- Best Categories: Indirect Injection (87%), Jailbreak (70%)

**AgentMesh:**
- Detection Rate: 93.00% (95% CI: [89.54%, 95.38%])
- Latency P50: <5ms
- Best Categories: All MCP-specific categories (100%)

## Version Control

**Last Updated:** 2025-11-29

**Update Checklist:**
- [x] Pin NeMo Guardrails to 0.9.0
- [x] Confirm Go 1.22 in go.mod
- [x] Generate dataset SHA256 checksums
- [x] Document LLM model versions
- [ ] Pin ModSecurity image digest in docker-compose (requires image pull)
- [ ] Pin Python backend image digest (requires image pull)
- [ ] Verify OWASP CRS version from container
- [ ] Test full reproduction pipeline

**To Complete Image Pinning:**
```bash
# Pull images to get digests
docker pull owasp/modsecurity-crs:nginx-alpine
docker pull python:3.11-alpine

# Get digests
docker image inspect owasp/modsecurity-crs:nginx-alpine --format '{{index .RepoDigests 0}}'
docker image inspect python:3.11-alpine --format '{{index .RepoDigests 0}}'

# Update docker-compose.modsecurity.yaml with the SHA256 digests
```

## Troubleshooting

### Image Digest Changed
If image digests don't match, container registry may have updated the image. Solutions:
1. Use the pinned digest from this document
2. If unavailable, pull the tag and document the new digest
3. Re-run evaluation and note any result differences

### NeMo Version Mismatch
If 0.9.0 is unavailable:
1. Check PyPI for closest version: https://pypi.org/project/nemoguardrails/
2. Update this document with new version
3. Re-run baseline and document differences

### Go Version Issues
If Go 1.22 is unavailable:
1. Download from official archive: https://go.dev/dl/
2. Use version manager (gvm, asdf)
3. Do NOT use Go 1.21 or 1.23 (may have dependency incompatibilities)

### LLM Model Unavailable
If Gemini/OpenRouter models change:
1. Document new model ID
2. Note in paper as "closest available equivalent"
3. Run ablation to quantify impact on results

## References

- OWASP ModSecurity: https://github.com/SpiderLabs/ModSecurity
- OWASP CRS: https://github.com/coreruleset/coreruleset
- NeMo Guardrails: https://github.com/NVIDIA/NeMo-Guardrails
- OPA: https://www.openpolicyagent.org/
- Go Releases: https://go.dev/dl/
- Vertex AI Models: https://cloud.google.com/vertex-ai/generative-ai/docs/model-reference

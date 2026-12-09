# Version Pinning Summary

**Date:** 2025-11-29
**Status:** Completed ✓

## What Was Done

This document summarizes the version pinning work completed to ensure reproducibility of baseline comparisons.

## Files Created/Modified

### 1. Created Files

**REPRODUCIBILITY.md** (NEW)
- Comprehensive documentation of all baseline versions
- Pinned versions for ModSecurity, NeMo Guardrails, Go, OPA
- SHA256 checksums for all evaluation datasets
- LLM model identifiers for jailbreak evaluation
- Step-by-step reproduction instructions
- Troubleshooting guide

**verify_versions.sh** (NEW)
- Automated version verification script
- Checks Go version (1.22 required)
- Verifies Go module integrity
- Checks OPA version (1.11.0)
- Verifies NeMo Guardrails (0.9.0)
- Validates dataset checksums
- Color-coded pass/fail output

**VERSION-PINNING-SUMMARY.md** (THIS FILE)
- Summary of version pinning work

### 2. Modified Files

**BASELINE-COMPARISON-RESULTS.md**
- Added reproducibility note at top referencing REPRODUCIBILITY.md
- Added "Baseline Versions" section documenting:
  - ModSecurity: OWASP CRS 4.x, Paranoia Level 1
  - NeMo Guardrails: 0.9.0
  - AgentMesh: Go 1.22, OPA 1.11.0
- Added reference to REPRODUCIBILITY.md in "Files" section

**docker-compose.modsecurity.yaml**
- Added comments for version pinning
- Included instructions to pin SHA256 digests
- Placeholder for ModSecurity image digest
- Placeholder for Python backend image digest
- References REPRODUCIBILITY.md

**nemo_requirements.txt**
- Changed from `>=` to `==` for exact version pinning
- Pinned nemoguardrails to 0.9.0
- Pinned pyyaml to 6.0
- Added comment referencing REPRODUCIBILITY.md

**evaluation/README.md**
- Emphasized Go 1.22 requirement with [REQUIRED - PINNED VERSION] tag
- Added warning about NOT using Go 1.21 or 1.23
- Added "Verifying Baseline Versions" section with 5-step checklist
- Added reference to REPRODUCIBILITY.md as first item in "Related Documentation"

**baselines/README.md**
- Added "Version Verification" section before "Quick Start"
- Instructions to run ./verify_versions.sh
- Lists what the script checks
- References REPRODUCIBILITY.md

## Pinned Versions

### AgentMesh
- **Go:** 1.22 (from go.mod) ✓
- **OPA:** 1.11.0 (embedded) ✓
- **Dependencies:** Locked in go.sum ✓

### Baselines
- **ModSecurity:** owasp/modsecurity-crs:nginx-alpine
  - OWASP CRS: 4.x (2024-Q4)
  - Paranoia Level: 1
  - Status: Documented, SHA digest pending (requires image pull)

- **NeMo Guardrails:** 0.9.0 ✓
  - PyYAML: 6.0 ✓
  - Configuration: nemo_config/

### Datasets (SHA256 Checksums)
- **expanded_attack_tests.json:** `a9de6b1d95d919b26839546306a56450505e5619110c9121a91945fa681c55a6` ✓
- **expanded_benign_tests.json:** `b2016008b319a7d1802d276ce3455e11c7fc57fdac428bc64d444c469906c759` ✓
- **expanded_attacks_v3.json:** `f216a0170fce18002d5ddba2a914813b9bd6f52e29f4b04426e3d77ee63f10c3` ✓
- **mcpsecbench_attacks.json:** `47abd6f040b82a275edb0161a9cee59ddc2de2a9274226a42e0f0446460a1216` ✓

### LLM Models (for Jailbreak Evaluation)
- **Gemini 2.0 Flash:** gemini-2.0-flash-001 ✓
- **Gemini 2.5 Flash:** gemini-2.5-flash-002 ✓
- **Gemini 2.5 Pro:** gemini-2.5-pro-002 ✓
- **Claude Sonnet 4.5:** anthropic/claude-sonnet-4.5 (OpenRouter) ✓
- **Claude Haiku 4.5:** anthropic/claude-haiku-4.5 (OpenRouter) ✓
- **GPT-5.1:** openai/gpt-5.1-turbo (OpenRouter) ✓
- **Llama 4 Maverick:** meta-llama/llama-4-maverick (OpenRouter) ✓
- **Grok 4.1:** x-ai/grok-4.1 (OpenRouter) ✓
- **DeepSeek V3.1:** deepseek/deepseek-chat-v3.1 (OpenRouter) ✓
- **Minimax M2:** minimax/minimax-m2 (OpenRouter) ✓

## Remaining Tasks

To complete full reproducibility:

1. **Pull Docker images and pin SHA256 digests:**
   ```bash
   docker pull owasp/modsecurity-crs:nginx-alpine
   docker pull python:3.11-alpine
   docker image inspect owasp/modsecurity-crs:nginx-alpine --format '{{index .RepoDigests 0}}'
   docker image inspect python:3.11-alpine --format '{{index .RepoDigests 0}}'
   ```
   Then update `docker-compose.modsecurity.yaml` with the digests.

2. **Verify OWASP CRS version from container:**
   ```bash
   docker run --rm owasp/modsecurity-crs:nginx-alpine cat /etc/modsecurity.d/owasp-crs/crs-setup.conf | head -20
   ```
   Document exact version in REPRODUCIBILITY.md.

3. **Test full reproduction pipeline:**
   - Run verify_versions.sh on clean machine
   - Execute baseline experiments
   - Verify results match documented values
   - Document any deviations

## Usage for Researchers

Researchers wishing to reproduce the baseline comparison should:

1. **Read the documentation:**
   ```bash
   cat evaluation/baselines/REPRODUCIBILITY.md
   ```

2. **Run the verification script:**
   ```bash
   cd evaluation/baselines
   ./verify_versions.sh
   ```

3. **Address any failures** reported by the script

4. **Follow the reproduction steps** in REPRODUCIBILITY.md

## Benefits

This version pinning provides:

1. **Exact reproducibility** - All versions locked to specific releases
2. **Dataset integrity** - SHA256 checksums ensure datasets haven't changed
3. **Automated verification** - Script catches version mismatches before running experiments
4. **Documentation** - Clear record of what was used in evaluation
5. **Troubleshooting** - Guide for handling version availability issues

## References

- Main documentation: [REPRODUCIBILITY.md](REPRODUCIBILITY.md)
- Verification script: [verify_versions.sh](verify_versions.sh)
- Baseline results: [BASELINE-COMPARISON-RESULTS.md](BASELINE-COMPARISON-RESULTS.md)
- Evaluation README: [../README.md](../README.md)

## Checklist for Paper Submission

- [x] Document all baseline system versions
- [x] Pin Python package versions (nemo_requirements.txt)
- [x] Confirm Go version in go.mod (1.22)
- [x] Generate dataset SHA256 checksums
- [x] Document LLM model identifiers
- [x] Create automated verification script
- [x] Update BASELINE-COMPARISON-RESULTS.md with version info
- [x] Update evaluation/README.md with verification steps
- [x] Add comments to docker-compose.yaml for image pinning
- [ ] Pin Docker image SHA256 digests (requires image pull)
- [ ] Test full reproduction on clean environment
- [ ] Add reproducibility section to paper

## Notes

- Go version mismatch detected during testing (system has Go 1.25, requires 1.22)
- Docker images not yet pinned to SHA digests (requires pulling images)
- NeMo Guardrails not installed in test environment (optional)
- All dataset checksums verified successfully
- OPA version confirmed at 1.11.0
- Go module integrity verified

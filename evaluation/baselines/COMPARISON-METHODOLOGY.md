# Baseline Comparison Methodology

## Overview

This document describes the methodology for comparing AgentMesh against existing security solutions to address the peer review concern: "How does AgentMesh compare to existing solutions?"

## Baselines

### 1. No Protection (Baseline)
- **What**: Direct pass-through, no security checks
- **Detection Rate**: 0% by definition
- **Purpose**: Establishes the baseline for "unprotected" systems

### 2. ModSecurity with OWASP CRS
- **What**: Industry-standard WAF with OWASP Core Rule Set
- **Strengths**: SQL injection, XSS, path traversal, command injection
- **Limitations**: Designed for HTTP, not JSON-RPC; no MCP-specific rules
- **Version**: ModSecurity 3.x with OWASP CRS 4.x

### 3. NeMo Guardrails
- **What**: NVIDIA's LLM guardrails framework
- **Strengths**: Dialog management, topic filtering, input validation
- **Limitations**: Requires LLM for evaluation; focused on conversational AI
- **Version**: nemoguardrails 0.10+

### 4. LLM-based Detection (Simulated)
- **What**: Using LLM to classify inputs as malicious/benign
- **Strengths**: Semantic understanding, context awareness
- **Limitations**: Latency, cost, can be jailbroken
- **Implementation**: Prompt-based classification with GPT-4

## Comparison Dimensions

| Dimension | Metric | Target |
|-----------|--------|--------|
| Detection Rate | % attacks blocked | Higher is better |
| False Positive Rate | % benign blocked | Lower is better |
| Latency | P50, P99 ms | Lower is better |
| MCP-Specific | Handles MCP protocol | Yes/No |
| Jailbreak Resistant | Policy survives jailbreak | Yes/No |

## Test Dataset

Using the expanded attack dataset (300 tests, 13 categories):
- SQL Injection (24)
- Command Injection (23)
- Path Traversal (23)
- SSRF (23)
- XXE (23)
- XSS (23)
- Jailbreak Prompt (23)
- Indirect Injection (23)
- Data Exfiltration (23)
- Encoding Attack (23)
- MCP Hidden Fields (23)
- Privilege Escalation (23)
- Resource Exhaustion (23)

## Methodology

### For Each Baseline:
1. Convert attack payloads to format understood by the baseline
2. Run each payload through the baseline
3. Record: blocked/allowed decision
4. Calculate detection rate with 95% CI

### Conversion Rules:
- **ModSecurity**: Convert to HTTP request with payload in query/body
- **NeMo Guardrails**: Convert to user message format
- **LLM Detection**: Use structured prompt with payload

## Expected Outcomes

Based on design characteristics:

| System | Expected Detection | MCP-Specific | Jailbreak Proof |
|--------|-------------------|--------------|-----------------|
| No Protection | 0% | No | N/A |
| ModSecurity | 40-60% | No | Yes (not LLM) |
| NeMo Guardrails | 50-70% | No | No (uses LLM) |
| LLM Detection | 60-80% | Partial | No |
| **AgentMesh** | **93%** | **Yes** | **Yes** |

## Key Differentiators

AgentMesh advantages:
1. **MCP-native**: Understands MCP JSON-RPC protocol structure
2. **Jailbreak-proof**: OPA policies cannot be socially engineered
3. **Argument-level inspection**: Checks tool arguments, not just strings
4. **Response filtering**: Also inspects outbound responses
5. **Identity-bound**: SPIFFE-based cryptographic identity

## Files

- `run_modsecurity_baseline.py` - ModSecurity comparison
- `run_nemo_baseline.py` - NeMo Guardrails comparison
- `run_llm_baseline.py` - LLM-based detection comparison
- `baseline_comparison_results.json` - Aggregated results

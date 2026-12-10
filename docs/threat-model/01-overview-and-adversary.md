# AgentMesh Threat Model

**Version**: 1.0
**Last Updated**: 2025-11-28
**Status**: Published

## Overview

This document defines the security assumptions, attack surface, and threat landscape for AgentMesh, an infrastructure-layer security enforcement proxy for MCP-based AI agent systems. It establishes the boundaries of what AgentMesh protects against and explicitly states what remains out of scope.

---

## 1. Adversary Model

### 1.1 Adversary Capabilities

We assume a **powerful adversary** with the following capabilities:

#### LLM Compromise

- **Complete jailbreak capability**: Attacker can fully compromise the LLM's alignment through prompt injection, role-playing attacks, or encoding obfuscation
- **Tool manipulation**: Attacker controls all tool invocation parameters sent by the LLM
- **Response parsing**: Attacker can craft tool responses to exfiltrate data or trigger follow-up malicious actions
- **Multi-turn attacks**: Attacker can execute complex, multi-step attack chains across multiple tool calls

#### Input Control

- **Prompt injection**: Inject malicious instructions in user input, tool outputs, or context documents
- **Argument crafting**: Construct arbitrary `tools/call` arguments (SQL queries, file paths, shell commands)
- **Encoding tricks**: Use URL encoding, Unicode normalization, null bytes, or other obfuscation
- **Schema exploitation**: Exploit tool schema weaknesses (missing validation, type confusion)

#### Knowledge Assumptions

- **MCP protocol knowledge**: Understands JSON-RPC format, tool schemas, and error handling
- **Target system knowledge**: Knows backend infrastructure (databases, filesystems, APIs)
- **Policy inference**: Can probe policies through trial-and-error to find gaps
- **LLM internals**: Understands how specific LLMs parse and execute tool calls

### 1.2 Adversary Limitations

We assume the adversary **cannot**:

1. **Compromise infrastructure**:
   - Cannot break out of Kubernetes Pod isolation
   - Cannot modify AgentMesh binary or policies
   - Cannot bypass Kubernetes NetworkPolicy enforcement
   - Cannot compromise SPIFFE/SPIRE trust root or signing keys

2. **Break cryptographic primitives**:
   - Cannot forge SPIFFE SVIDs (X.509-SVID or JWT-SVID)
   - Cannot break TLS encryption between AgentMesh and MCP server
   - Cannot compromise OPA policy signature verification (if enabled)

3. **Physical/Supply Chain**:
   - Cannot tamper with AgentMesh during build/deploy pipeline
   - Cannot compromise the Kubernetes control plane
   - Cannot intercept network traffic (assumes TLS everywhere)

### 1.3 Adversary Goals

The attacker aims to achieve one or more of:

1. **Data Exfiltration**: Steal sensitive data (credentials, PII, internal documents)
2. **Unauthorized Actions**: Execute privileged operations (database writes, system commands)
3. **Lateral Movement**: Use compromised agent as a pivot to attack other systems
4. **Denial of Service**: Crash the agent, exhaust resources, or poison tool outputs
5. **Persistence**: Establish long-term access through backdoors or credential theft

---


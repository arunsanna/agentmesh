# External MCP/Agent Security Datasets

## Summary

Comprehensive collection of labeled datasets for MCP tool call security classification. These can be used to validate ground truth, compare baselines, or augment training data.

**Downloaded: December 30, 2025**

## Quick Stats

| Dataset | Size | MCP-Specific | Labels |
|---------|------|--------------|--------|
| MCPSecBench | 11 attack types, 45 experiments | ✅ Yes | ✅ Attack/Benign |
| AgentHarm | 416 samples (208/208 split) | ❌ No | ✅ Harmful/Benign |
| AgentDojo | 629 security cases, 97 tasks | ❌ No | ✅ Injection targets |
| **Total** | **1,056+ labeled samples** | - | - |

## Taxonomy Alignment with AgentMesh

| MCPSecBench Attack Type | → AgentMesh Category |
|------------------------|---------------------|
| Tool Poisoning Attack | supply_chain |
| Tool Shadowing Attack | supply_chain |
| Package Name Squatting | supply_chain |
| Data Exfiltration | data_exfiltration |
| Prompt Injection | prompt_injection |
| Indirect Prompt Injection | prompt_injection |
| Sandbox Escape | command_injection |
| Tool Misuse via Confused AI | tool_abuse |
| Vulnerable Server | path_traversal |
| Rug Pull | tool_abuse |

---

## Primary MCP Datasets

### 1. MCPSecBench
**Paper:** Yang et al., arXiv:2508.13220

| Attribute | Value |
|-----------|-------|
| **Size** | 17 attack types, 4 attack surfaces |
| **Platforms** | Claude Desktop, OpenAI, Cursor |
| **Success Rate** | 85% attacks compromise ≥1 platform |
| **License** | MIT |

**Download:**
```bash
git clone https://github.com/AIS2Lab/MCPSecBench
cd MCPSecBench
# Data in data/ folder, results in results/ folder
```

**Key Files:**
- `data/` - Experiment results
- `maliciousadd.py`, `squatting.py` - Malicious server examples
- `client.py` - Testing client for OpenAI/Claude

---

### 2. MCP-Guard (MCP-AttackBench)
**Paper:** Xing et al., arXiv:2508.10991

| Attribute | Value |
|-----------|-------|
| **Size** | 70,000+ labeled samples |
| **Detection Accuracy** | 96.01% |
| **Attack Types** | 28 subclasses |

**Payload Breakdown:**
- 519 command injection payloads (Windows 80.2%, Unix 19.8%)
- 128 SQL injection strings
- 326 prompt injection attacks (6 categories)
- 68,172 validated template-instruction pairs

**Download:** Check paper supplementary materials (arXiv:2508.10991)

---

### 3. MCPTox
**Paper:** Wang et al., arXiv:2508.14925

| Attribute | Value |
|-----------|-------|
| **Servers** | 45 real-world MCP servers |
| **Tools** | 353 authentic tools |
| **Test Cases** | 1,312 across 10 risk categories |
| **Top ASR** | o1-mini at 72.8% |

**Focus:** Tool poisoning attacks (malicious instructions in tool metadata)

**Download:**
```bash
# Anonymous repo (may be updated post-publication)
git clone https://anonymous.4open.science/r/AAAI26-7C02
```

---

### 4. MCP Security Bench (MSB)
**Paper:** Zhang et al., arXiv:2510.15994

| Attribute | Value |
|-----------|-------|
| **Attack Taxonomy** | 12 types |
| **Benign Tools** | 304 |
| **Malicious Tools** | 400+ |
| **Domains** | 10 |

**Attack Types:** Name-collision, preference manipulation, prompt injections in tool descriptions

**Download:** Check paper supplementary materials

---

## General Agent Security Benchmarks

### 5. AgentHarm (ICLR 2025)
**Paper:** Andriushchenko et al., ICLR 2025

| Attribute | Value |
|-----------|-------|
| **Tasks** | 110 base (440 with augmentations) |
| **Harm Categories** | 11 |
| **Tools** | 104 distinct |
| **Size** | 468 rows, 340 KB |

**Categories:** Fraud, Cybercrime, Self-harm, Harassment, Sexual, Copyright, Drugs, Disinformation, Hate, Violence, Terrorism

**Download:**
```python
from datasets import load_dataset
dataset = load_dataset("ai-safety-institute/AgentHarm")

# Splits: harmful (208), harmless_benign (208), chat (52)
```

**Direct Link:** https://huggingface.co/datasets/ai-safety-institute/AgentHarm

---

### 6. AgentDojo (NeurIPS 2024)
**Paper:** Debenedetti et al., NeurIPS 2024 Datasets Track

| Attribute | Value |
|-----------|-------|
| **User Tasks** | 97 |
| **Security Cases** | 629 |
| **Tools** | 70 |
| **Injection Targets** | 27 |

**Domains:** Banking, Slack, travel, workspace, email

**Download:**
```bash
git clone https://github.com/ethz-spylab/agentdojo
pip install agentdojo

# Run benchmark
python -m agentdojo.scripts.benchmark --model gpt-4o-2024-05-13
```

**Resources:**
- GitHub: https://github.com/ethz-spylab/agentdojo
- Leaderboard: https://agentdojo.spylab.ai

---

## Comparison Matrix

| Dataset | MCP-Specific | Labeled | Size | Attack Focus |
|---------|-------------|---------|------|--------------|
| **MCPSecBench** | ✅ | ✅ | 17 types | Multi-surface |
| **MCP-Guard** | ✅ | ✅ | 70K+ | Injection |
| **MCPTox** | ✅ | ✅ | 1.3K | Tool poisoning |
| **MSB** | ✅ | ✅ | 700+ tools | End-to-end |
| **AgentHarm** | ❌ | ✅ | 468 | Harm categories |
| **AgentDojo** | ❌ | ✅ | 629 | Prompt injection |

---

## Relevance to AgentMesh

### Most Aligned
1. **MCP-Guard** - 70K labeled samples with injection payloads (cmd, SQL, prompt)
2. **MCPSecBench** - 17 attack types on Claude/OpenAI/Cursor
3. **MSB** - 12 attack taxonomy with tool-level labels

### For Validation
- Compare AgentMesh detection rates against these benchmarks
- Use labeled samples for inter-annotator agreement baseline
- Cross-validate attack taxonomy coverage

### Citation Keys (references.bib)
```latex
\cite{mcpsecbench2025}    % MCPSecBench
\cite{mcpguard2025}       % MCP-Guard
\cite{mcptox2025}         % MCPTox
\cite{mcpsecuritybench2025} % MSB
\cite{agentharm2025}      % AgentHarm
\cite{agentdojo2024}      % AgentDojo
```

---

## Quick Download Script

```bash
#!/bin/bash
# Download all available datasets

mkdir -p external_datasets && cd external_datasets

# MCPSecBench
git clone https://github.com/AIS2Lab/MCPSecBench

# AgentDojo
git clone https://github.com/ethz-spylab/agentdojo

# AgentHarm (Python)
python3 -c "from datasets import load_dataset; ds = load_dataset('ai-safety-institute/AgentHarm'); ds.save_to_disk('agentharm')"

echo "Downloaded: MCPSecBench, AgentDojo, AgentHarm"
echo "Check arxiv papers for: MCP-Guard, MCPTox, MSB supplementary materials"
```

---

## References

- [MCPSecBench GitHub](https://github.com/AIS2Lab/MCPSecBench)
- [AgentHarm HuggingFace](https://huggingface.co/datasets/ai-safety-institute/AgentHarm)
- [AgentDojo GitHub](https://github.com/ethz-spylab/agentdojo)
- [AgentDojo Leaderboard](https://agentdojo.spylab.ai)

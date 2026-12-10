## 6. Security Properties

### 6.1 Formal Guarantees

**Property 1 (Attack Surface Reduction)**:
_OPA policies enforce deterministic blocking when LLM alignment fails._

- **Rationale**: AgentMesh enforces deny-by-default. OPA cannot be "jailbroken" - it's deterministic code, not an LLM.

**Property 2 (Immune to Prompt Injection)**:
_Policy decisions are made by code, not convinced by prompts._

- **Rationale**: OPA evaluates arguments deterministically. Unlike LLM guardrails, OPA provides consistent enforcement regardless of social engineering attempts.

**Property 3 (Fail-Safe Defaults)**:
_If AgentMesh crashes or policies fail to load, all requests are denied._

- **Rationale**: Default action is `deny`. No policy = no access.
- **Evidence**: Unit tests verify `PolicyEngine.Evaluate()` returns `deny` on error

---


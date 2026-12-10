## 7. Future Work: Response Filtering

**Status**: Response inspection is now implemented: the proxy evaluates every upstream response with method `response/inspect`. This section keeps the original proposal for context.

### 7.1 Threat Scenario

1. User asks agent: _"Show me the database schema"_
2. Agent calls `execute_sql` with `query: "SELECT * FROM information_schema.tables"`
3. AgentMesh allows (benign SQL)
4. MCP server returns entire schema (including sensitive table names)
5. Jailbroken LLM exfiltrates schema via next tool call

### 7.2 Proposed Defense

Add **response filtering policies** to sanitize MCP server responses:

```rego
# policies/rego/response_filter.rego
package agentmesh.response

deny[msg] {
    # Block responses containing AWS keys
    input.result contains "AKIA"
    msg := "Response contains AWS access key"
}

deny[msg] {
    # Redact PII from database results
    has_pii(input.result)
    msg := "Response contains PII, redacting"
}
```

### 7.3 Implementation Timeline

- **Phase 1** (Current): Request-side enforcement only
- **Phase 2** (Q2 2025): Add response filtering to policy engine
- **Phase 3** (Q3 2025): Evaluate impact on false positives and usability

---


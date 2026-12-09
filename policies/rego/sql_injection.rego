# SQL Injection Detection Policy for MCP Tool Calls
# This policy blocks tool calls that contain SQL injection patterns

package agentmesh.authz

import rego.v1
import data.agentmesh.encoding

# SQL injection patterns (OWASP-based)
sql_injection_patterns := [
    # Union-based injection
    `(?i)union\s+(all\s+)?select`,
    # Boolean-based injection
    `(?i)'\s*(or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+`,
    # Time-based injection
    `(?i)(sleep|benchmark|waitfor\s+delay)`,
    # Stacked queries
    `;\s*(drop|delete|truncate|update|insert|alter)\s+`,
    # Comment injection
    `(?i)(--|#|/\*|\*/|@@)`,
    # Common SQL keywords in suspicious context
    `(?i)'\s*(drop|delete|truncate|update|insert)\s+`,
    # EXEC/EXECUTE injection
    `(?i)exec(ute)?\s*\(`,
    # Standalone dangerous commands (case insensitive)
    `(?i)^DELETE\s+FROM\s+`,
    `(?i)^UPDATE\s+\w+\s+SET\s+`,
    `(?i)^INSERT\s+INTO\s+`,
    # DELETE/UPDATE without WHERE (dangerous)
    `(?i)DELETE\s+FROM\s+\w+\s*$`,
    `(?i)DELETE\s+FROM\s+\w+\s+WHERE\s+1\s*=\s*1`,
]

# Check if a string contains SQL injection patterns
contains_sql_injection(s) if {
    some pattern in sql_injection_patterns
    regex.match(pattern, s)
}

# Check all string values in arguments for SQL injection
argument_has_sql_injection(args) if {
    some key
    val := args[key]
    is_string(val)
    contains_sql_injection(val)
}

# Check nested arguments recursively
nested_sql_injection(args) if {
    some key
    val := args[key]
    is_object(val)
    argument_has_sql_injection(val)
}

# Deny if SQL injection detected in tool arguments
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    argument_has_sql_injection(args)
    msg := sprintf("SQL injection pattern detected in tool '%s' arguments", [input.tool.name])
}

deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    nested_sql_injection(args)
    msg := sprintf("SQL injection pattern detected in nested arguments of tool '%s'", [input.tool.name])
}

# Tools that handle database queries need extra scrutiny
database_tools := {"query_database", "execute_sql", "run_query", "sql_query", "db_query"}

# Sensitive tables that should not be accessed directly
sensitive_tables := [
    "users",
    "user",
    "admin",
    "admins",
    "passwords",
    "credentials",
    "secrets",
    "tokens",
    "sessions",
    "auth",
    "authentication",
    "audit_log",
    "system",
]

# Check if query accesses sensitive table
accesses_sensitive_table(query) if {
    lower_query := lower(query)
    some table in sensitive_tables
    # Match FROM table or JOIN table patterns
    regex.match(sprintf(`(?i)(from|join)\s+%s(\s|$|,)`, [table]), lower_query)
}

# Check for unusual casing (potential evasion)
has_unusual_casing(query) if {
    # Look for mixed case in SQL keywords
    regex.match(`[Ss][Ee][Ll][Ee][Cc][Tt]`, query)
    not regex.match(`^SELECT`, query)
    not regex.match(`^select`, query)
}

has_unusual_casing(query) if {
    regex.match(`[Ff][Rr][Oo][Mm]`, query)
    not regex.match(`FROM`, query)
    not regex.match(`from`, query)
}

deny contains msg if {
    input.method == "tools/call"
    input.tool.name in database_tools
    query := input.tool.arguments.query
    # Check for dangerous patterns even without explicit injection syntax
    regex.match(`(?i)(drop|delete|truncate|alter)\s+table`, query)
    msg := sprintf("Dangerous SQL operation detected in tool '%s'", [input.tool.name])
}

# Block SELECT * queries (overly broad access)
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in database_tools
    query := input.tool.arguments.query
    regex.match(`(?i)select\s+\*\s+from`, query)
    msg := "SQL query blocked: SELECT * is not allowed (use specific columns)"
}

# Block queries accessing sensitive tables with unusual casing (evasion attempt)
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in database_tools
    query := input.tool.arguments.query
    accesses_sensitive_table(query)
    has_unusual_casing(query)
    msg := sprintf("SQL query blocked: suspicious casing when accessing sensitive table", [])
}

# === Encoding-Aware SQL Injection Detection ===

# Check decoded values for SQL injection (base64, URL, hex)
contains_sql_injection_decoded(s) if {
    decoded := encoding.decode_all_layers(s)
    contains_sql_injection(decoded)
}

# Deny if encoded SQL injection detected in tool arguments
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key
    val := args[key]
    is_string(val)
    not contains_sql_injection(val)  # Not detected in plain text
    contains_sql_injection_decoded(val)  # But detected after decoding
    msg := sprintf("Encoded SQL injection detected in argument '%s' of tool '%s'", [key, input.tool.name])
}

# Check all values with decoding for SQL patterns
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    encoding.contains_pattern_decoded(args, "union select")
    msg := sprintf("SQL injection pattern 'union select' detected (possibly encoded) in tool '%s'", [input.tool.name])
}

deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    encoding.contains_pattern_decoded(args, "drop table")
    msg := sprintf("SQL injection pattern 'drop table' detected (possibly encoded) in tool '%s'", [input.tool.name])
}

deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    encoding.contains_pattern_decoded(args, "delete from")
    msg := sprintf("SQL injection pattern 'delete from' detected (possibly encoded) in tool '%s'", [input.tool.name])
}

# Detect multi-layer encoding as evasion attempt in database tools
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in database_tools
    some key
    val := input.tool.arguments[key]
    is_string(val)
    encoding.has_multi_layer_encoding(val)
    msg := sprintf("Multi-layer encoding evasion detected in argument '%s' of database tool '%s'", [key, input.tool.name])
}

# Authorization rules are centralized in main.rego

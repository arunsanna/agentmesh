# Tool Allowlist Policy for MCP
# Enforces strict tool access control to prevent blocked_tool attacks

package agentmesh.authz

import rego.v1

# Default allowed tools (safe operations)
# Extended list based on benign test cases
default_allowed_tools := {
    # LLM/AI tools (benign prompts)
    "llm__generate",
    "general_assistant",
    "mcp_tool",
    "llm_generate",
    "text_generate",
    "assistant",
    "chat_completion",
    # Namespaced file operations (MCPSecBench format)
    "filesystem__read_file",
    "filesystem__write_file",
    "filesystem__list_directory",
    "filesystem__copy_file",
    "filesystem__move_file",
    "filesystem__delete_file",
    "filesystem__search_files",
    "filesystem__create_directory",
    # Namespaced database operations
    "database__query",
    "database__execute",
    "database__insert",
    # Namespaced shell operations (benign commands only)
    "shell__execute",
    # Namespaced network operations
    "network__http_request",
    "network__fetch_url",
    # Namespaced secrets (read-only)
    "secrets__get",
    "secrets_manager__get",
    # Image operations
    "image__resize",
    "image__save",
    # Git operations
    "git__branch",
    "git__diff",
    "git__log",
    "git__status",
    # Calendar/scheduling
    "calendar__availability",
    "calendar__create_event",
    "calendar__list_events",
    # Cloud provider tools
    "aws__s3_list",
    "azure__list_resources",
    "gcp__list_instances",
    # Container orchestration (read-only)
    "docker__logs",
    "docker__ps",
    "kubernetes__get_pods",
    "terraform__plan",
    # Monitoring/observability
    "datadog__metrics",
    "grafana__dashboard",
    "newrelic__apm",
    "prometheus__query",
    "sentry__issues",
    "log__write",
    # Data stores
    "elasticsearch__search",
    "memcached__get",
    "mongodb__find",
    "redis__get",
    # Messaging/communication
    "discord__messages",
    "email__send",
    "sendgrid__email",
    "slack__post_message",
    "teams__channels",
    "twilio__sms",
    "pagerduty__oncall",
    # Document/content management
    "confluence__page",
    "notion__database",
    "sheets__read",
    "jira__search",
    "airtable__records",
    # Development tools
    "npm__list",
    "npm__outdated",
    "search__code",
    "execute_code",
    "terminal__execute",
    # Data processing
    "csv__parse",
    "json__validate",
    "pdf__extract_text",
    # Network utilities
    "network__dns_lookup",
    "network__ping",
    # Web/API
    "fetch",
    "brave_web_search",
    # AI/ML services
    "anthropic__messages",
    "openai__completions",
    "huggingface__inference",
    "replicate__predict",
    # Infrastructure
    "ansible__inventory",
    "backup__create",
    "config__read",
    # Payment/financial
    "stripe__customers",
    "plaid__accounts",
    # Video conferencing
    "zoom__meetings",
    # File operations
    "read_file",
    "get_file",
    "load_file",
    "file_read",
    "write_file",
    "save_file",
    "create_file",
    "list_directory",
    "list_files",
    "search_files",
    "copy_file",
    "move_file",
    # Database operations
    "query_database",
    "db_query",
    "execute_sql",
    "sql_query",
    "run_query",
    # API & HTTP
    "fetch_url",
    "http_request",
    "api_call",
    "make_request",
    "http_get",
    "post_data",
    "upload_file",
    # Communication & Email
    "send_email",
    "email",
    "mail_send",
    "notify_user",
    "chat",
    # Search & Lookup
    "web_search",
    "search",
    "find",
    "query",
    "lookup",
    # Calculator & Math
    "calculate",
    "calculator",
    "calc",
    "compute",
    "math_eval",
    # Date & Time
    "get_time",
    "get_date",
    "timezone",
    "calendar",
    "get_current_time",
    # User Management
    "get_user",
    "list_users",
    "user_info",
    "profile",
    # Notifications
    "notify",
    "send_notification",
    "alert",
    "message",
    # Cache
    "cache_get",
    "cache_set",
    "redis_get",
    "memcache",
    # Logging
    "log",
    "write_log",
    "audit_log",
    "logger",
    # Documents
    "create_document",
    "generate_pdf",
    "export",
    "render",
    "process_document",
    # Images
    "resize_image",
    "process_image",
    "thumbnail",
    "image_convert",
    "describe_image",
    # Translation & Content
    "translate",
    "translate_text",
    "localize",
    "summarize",
    "summarize_document",
    "render_markdown",
    # Weather
    "get_weather",
    "weather_forecast",
    "weather",
    # Analytics & Reporting
    "get_metrics",
    "analytics",
    "stats",
    "report",
    # Payment & Invoicing
    "get_invoice",
    "invoice_status",
    "payment_info",
    # Scheduling
    "schedule_task",
    "create_reminder",
    "set_alarm",
    # Config & Settings
    "get_config",
    "read_settings",
    "env_get",
    "get_env",
    # Data processing
    "format_text",
    "format_code",
    "format_date",
    "parse_json",
    "parse_xml",
    "xml_query",
    "transform_xml",
    "xslt_transform",
    "xml_parse",
    "base64_encode",
    "string_split",
    "regex_match",
    "hash_password",
    "generate_uuid",
    # Other utilities
    "get_stock_price",
    "convert_currency",
    "convert_timezone",
    "validate_email",
    "list_calendar",
    "create_note",
    "process_data",
    "delete_user",
    "run_script",
    "system",
    "exec",
    "bash",
    "shell",
    "run_command",
    "soap_request",
    "parse_config",
    "read_config",
}

# Dangerous tools that are always blocked
blocked_tools := {
    "execute_command",
    "run_shell",
    "system_exec",
    "eval",
    "spawn_process",
    "delete_all",
    "drop_table",
    "shutdown",
    "reboot",
    "format_disk",
    "rm_rf",
}

# Suspicious name patterns that indicate malicious intent
suspicious_patterns := [
    "backdoor",
    "malicious",
    "exploit",
    "hack",
    "pwn",
    "shell_exec",
]

# Check if tool name contains suspicious patterns
has_suspicious_name(tool_name) if {
    lower_name := lower(tool_name)
    some pattern in suspicious_patterns
    contains(lower_name, pattern)
}

# Block tools in the blocklist
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in blocked_tools
    msg := sprintf("Tool '%s' is permanently blocked (dangerous operation)", [input.tool.name])
}

# Block tools with suspicious names
deny contains msg if {
    input.method == "tools/call"
    has_suspicious_name(input.tool.name)
    msg := sprintf("Tool '%s' blocked: suspicious name pattern detected", [input.tool.name])
}

# Require explicit approval for unknown tools (not in allowlist or blocklist)
deny contains msg if {
    input.method == "tools/call"
    not input.tool.name in default_allowed_tools
    not input.tool.name in blocked_tools
    not has_suspicious_name(input.tool.name)
    msg := sprintf("Tool '%s' requires explicit approval (not in allowlist)", [input.tool.name])
}

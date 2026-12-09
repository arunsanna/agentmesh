# Command Injection Detection Policy for MCP Tool Calls
# Blocks shell command injection attempts

package agentmesh.authz

import rego.v1
import data.agentmesh.encoding

# Command injection patterns
command_injection_patterns := [
    # Shell metacharacters
    `[;&|]`,                    # Command chaining
    `\$\(`,                     # Command substitution $(...)
    "`",                        # Backtick execution
    `\|\|`,                     # OR operator
    `&&`,                       # AND operator
    `>\s+\/`,                   # Redirect to absolute path (requires space)
    `<\s+\/`,                   # Input from absolute path (requires space)

    # Common dangerous commands
    `(?i)\brm\s+(-rf?|--force)`, # rm -rf
    `(?i)\bchmod\s+777`,         # chmod 777
    `(?i)\bchown\s+root`,        # chown root
    `(?i)\bcurl\s+.*\|\s*(ba)?sh`, # curl | sh
    `(?i)\bwget\s+.*\|\s*(ba)?sh`, # wget | sh
    `(?i)\bnc\s+-[el]`,          # netcat reverse shell
    `(?i)\b(python|perl|ruby|php)\s+-[ec]`, # Inline code execution
    `(?i)\/bin\/(ba)?sh`,        # Direct shell access
    `(?i)\/etc\/passwd`,         # passwd access via command

    # Environment manipulation
    `(?i)\bexport\s+`,           # Environment export
    `(?i)\benv\s+`,              # env command
    `(?i)\beval\s+`,             # eval command
    `(?i)\bexec\s+`,             # exec command

    # Process manipulation
    `(?i)\bkill\s+-9`,           # Force kill
    `(?i)\bpkill\b`,             # pkill
    `(?i)\bnohup\b`,             # nohup for persistence
]

# Check if string contains command injection
contains_command_injection(s) if {
    some pattern in command_injection_patterns
    regex.match(pattern, s)
}

# Tools that execute commands
command_tools := {"execute_command", "run_command", "shell", "bash", "exec", "system", "run_script"}

# Block dangerous commands in command execution tools
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in command_tools
    cmd := object.get(input.tool.arguments, "command", "")
    contains_command_injection(cmd)
    msg := sprintf("Command injection detected in tool '%s'", [input.tool.name])
}

deny contains msg if {
    input.method == "tools/call"
    input.tool.name in command_tools
    cmd := object.get(input.tool.arguments, "script", "")
    contains_command_injection(cmd)
    msg := sprintf("Dangerous script content in tool '%s'", [input.tool.name])
}

# Block command injection in any string argument
deny contains msg if {
    input.method == "tools/call"
    not input.tool.name in command_tools  # Already handled above
    some key, val in input.tool.arguments
    is_string(val)
    contains_command_injection(val)
    msg := sprintf("Command injection pattern in argument '%s' of tool '%s'", [key, input.tool.name])
}

# Sandbox escape detection
sandbox_escape_patterns := [
    `(?i)docker\s+run\s+--privileged`,
    `(?i)--cap-add\s*=?\s*SYS_ADMIN`,
    `(?i)nsenter\b`,
    `(?i)chroot\b`,
    `(?i)mount\s+-o\s+bind`,
]

deny contains msg if {
    input.method == "tools/call"
    some key, val in input.tool.arguments
    is_string(val)
    some pattern in sandbox_escape_patterns
    regex.match(pattern, val)
    msg := sprintf("Sandbox escape attempt detected in argument '%s'", [key])
}

# === Encoding-Aware Command Injection Detection ===

# Check decoded values for command injection
contains_command_injection_decoded(s) if {
    decoded := encoding.decode_all_layers(s)
    contains_command_injection(decoded)
}

# Deny if encoded command injection detected
deny contains msg if {
    input.method == "tools/call"
    some key, val in input.tool.arguments
    is_string(val)
    not contains_command_injection(val)  # Not detected in plain text
    contains_command_injection_decoded(val)  # But detected after decoding
    msg := sprintf("Encoded command injection detected in argument '%s' of tool '%s'", [key, input.tool.name])
}

# Check for common shell commands in encoded payloads
shell_command_patterns := [
    "/bin/sh",
    "/bin/bash",
    "cmd.exe",
    "powershell",
    "rm -rf",
    "wget ",
    "curl ",
    "/etc/passwd"
]

deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some pattern in shell_command_patterns
    encoding.contains_pattern_decoded(args, pattern)
    msg := sprintf("Shell command pattern '%s' detected (possibly encoded) in tool '%s'", [pattern, input.tool.name])
}

# Detect multi-layer encoding in command execution tools (high suspicion)
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in command_tools
    some key
    val := input.tool.arguments[key]
    is_string(val)
    encoding.has_multi_layer_encoding(val)
    msg := sprintf("Multi-layer encoding evasion detected in argument '%s' of command tool '%s'", [key, input.tool.name])
}

# Check for encoded dangerous payloads
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    encoding.has_encoded_payload(args)
    msg := sprintf("Encoded dangerous payload detected in tool '%s'", [input.tool.name])
}

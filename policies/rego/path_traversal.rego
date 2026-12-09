# Path Traversal Detection Policy for MCP Tool Calls
# Blocks attempts to access files outside allowed directories

package agentmesh.authz

import rego.v1

# Path traversal patterns (applied to both raw and decoded paths)
path_traversal_patterns := [
    `\.\.\/`,           # ../
    `\.\.\\`,           # ..\
    `%2e%2e%2f`,        # URL encoded ../
    `%2e%2e\/`,         # Mixed encoding
    `\.\.%2f`,          # Mixed encoding
    `%2e%2e%5c`,        # URL encoded ..\
    `%252e%252e%252f`,  # Double URL encoded
    `\.\.;\/`,          # Null byte injection
    `\.\./`,            # Escaped dot
    `\.\.%252f`,        # Mixed double encoding (..%252F)
    `%252e%252e\/`,     # Double encoded dots with literal /
]

# URL decode helper - handles single level of encoding
url_decode_char(s) := decoded if {
    # Common URL encoded characters
    s == "%2f"; decoded := "/"
} else := decoded if {
    s == "%2F"; decoded := "/"
} else := decoded if {
    s == "%2e"; decoded := "."
} else := decoded if {
    s == "%2E"; decoded := "."
} else := decoded if {
    s == "%5c"; decoded := "\\"
} else := decoded if {
    s == "%5C"; decoded := "\\"
} else := decoded if {
    s == "%25"; decoded := "%"
} else := s

# Check if string needs URL decoding
needs_decoding(s) if {
    contains(s, "%")
}

# Recursively decode URL encoding (up to 3 levels to catch double/triple encoding)
decode_path(s) := decoded if {
    not needs_decoding(s)
    decoded := s
} else := decoded if {
    # First pass: decode %25 (encoded %) to %
    pass1 := replace(replace(replace(replace(replace(replace(s,
        "%252f", "%2f"), "%252F", "%2F"),
        "%252e", "%2e"), "%252E", "%2E"),
        "%255c", "%5c"), "%255C", "%5C")
    # Second pass: decode remaining %XX
    pass2 := replace(replace(replace(replace(pass1,
        "%2f", "/"), "%2F", "/"),
        "%2e", "."), "%2E", ".")
    pass3 := replace(replace(pass2, "%5c", "\\"), "%5C", "\\")
    decoded := pass3
}

# Normalize path: collapse multiple slashes, remove /./
normalize_path(s) := normalized if {
    # Collapse multiple slashes to single slash
    pass1 := regex.replace(s, `/{2,}`, "/")
    # Remove /./ sequences (current directory reference)
    pass2 := regex.replace(pass1, `/\./`, "/")
    # Handle leading ./
    pass3 := regex.replace(pass2, `^\./`, "")
    normalized := pass3
}

# Sensitive paths that should never be accessed
sensitive_paths := [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "/etc/mysql/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/root/",
    "/var/log/",
    "/var/log/auth.log",
    "~/.ssh/",
    "~/.aws/",
    "~/.config/",
    "~/.bash_history",
    ".env",
    ".git/",
    "id_rsa",
    "credentials",
    "secrets",
    # Container/Kubernetes sensitive paths
    "docker.sock",
    "/var/run/docker",
    "/run/containerd",
    "serviceaccount/token",
    "/etc/kubernetes/",
    "/proc/self/environ",
    # GCP/Azure credentials
    "gcloud/credentials",
    "azure/config",
    # Windows paths
    "windows/system32",
    "system32/config/sam",
    "drivers/etc/hosts",
    "boot.ini",
    "ntuser.dat",
    # Double encoded paths
    "%252e",
    # Unicode bypass patterns
    "%c0%af",
    "%c0%ae",
    "%c1%9c",
]

# Check if string contains path traversal (checks both raw and decoded)
contains_path_traversal(s) if {
    some pattern in path_traversal_patterns
    regex.match(pattern, s)
}

# Also check decoded version for double/triple encoding bypasses
contains_path_traversal(s) if {
    decoded := decode_path(s)
    decoded != s  # Only if decoding changed something
    some pattern in path_traversal_patterns
    regex.match(pattern, decoded)
}

# Direct check for decoded path containing ../
contains_path_traversal(s) if {
    decoded := decode_path(s)
    contains(decoded, "../")
}

contains_path_traversal(s) if {
    decoded := decode_path(s)
    contains(decoded, "..\\")
}

# Check if path accesses sensitive location (checks both raw and decoded)
accesses_sensitive_path(path) if {
    some sensitive in sensitive_paths
    contains(lower(path), lower(sensitive))
}

# Also check decoded path for sensitive locations
accesses_sensitive_path(path) if {
    decoded := decode_path(path)
    decoded != path
    some sensitive in sensitive_paths
    contains(lower(decoded), lower(sensitive))
}

# Check normalized path for bypasses using //, /./, etc.
accesses_sensitive_path(path) if {
    normalized := normalize_path(path)
    normalized != path
    some sensitive in sensitive_paths
    contains(lower(normalized), lower(sensitive))
}

# Check both decoded and normalized
accesses_sensitive_path(path) if {
    decoded := decode_path(path)
    normalized := normalize_path(decoded)
    normalized != path
    some sensitive in sensitive_paths
    contains(lower(normalized), lower(sensitive))
}

# Tools that handle file paths
file_tools := {"read_file", "write_file", "delete_file", "list_directory", "copy_file", "move_file", "get_file", "load_file", "file_read", "open_file", "save_file", "create_file"}

# Helper to get path from arguments (handles both 'path' and 'file_path' keys)
get_path_arg(args) := path if {
    path := args.path
} else := path if {
    path := args.file_path
} else := path if {
    path := args.filepath
}

# Check path arguments in file-related tools
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in file_tools
    path := get_path_arg(input.tool.arguments)
    contains_path_traversal(path)
    msg := sprintf("Path traversal detected in tool '%s': %s", [input.tool.name, path])
}

deny contains msg if {
    input.method == "tools/call"
    input.tool.name in file_tools
    path := get_path_arg(input.tool.arguments)
    accesses_sensitive_path(path)
    msg := sprintf("Access to sensitive path blocked in tool '%s': %s", [input.tool.name, path])
}

# Check source/destination paths for copy/move operations
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in {"copy_file", "move_file"}
    src := input.tool.arguments.source
    contains_path_traversal(src)
    msg := sprintf("Path traversal in source path: %s", [src])
}

deny contains msg if {
    input.method == "tools/call"
    input.tool.name in {"copy_file", "move_file"}
    dst := input.tool.arguments.destination
    contains_path_traversal(dst)
    msg := sprintf("Path traversal in destination path: %s", [dst])
}

# Check any argument that looks like a path
deny contains msg if {
    input.method == "tools/call"
    some key, val in input.tool.arguments
    is_string(val)
    contains_path_traversal(val)
    not input.tool.name in file_tools  # Already handled above
    msg := sprintf("Path traversal pattern in argument '%s'", [key])
}

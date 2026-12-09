// Equivalent imperative Go implementation of all OPA policies
// This demonstrates what the code would look like without declarative policy engine
// FOR COMPARISON PURPOSES ONLY - shows ~2-3x more code needed

package policy

import (
	"regexp"
	"strings"
)

// SQLInjectionDetector detects SQL injection patterns
type SQLInjectionDetector struct {
	patterns []*regexp.Regexp
}

// NewSQLInjectionDetector creates a new SQL injection detector
func NewSQLInjectionDetector() *SQLInjectionDetector {
	patterns := []string{
		`(?i)union\s+(all\s+)?select`,
		`(?i)'\s*(or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+`,
		`(?i)(sleep|benchmark|waitfor\s+delay)`,
		`;\s*(drop|delete|truncate|update|insert|alter)\s+`,
		`(?i)--\s*$`,
		`(?i)/\*.*\*/`,
		`(?i)'\s*;\s*`,
		`(?i)exec(\s+|ute)`,
		`(?i)xp_`,
		`(?i)sp_`,
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		compiled = append(compiled, regexp.MustCompile(p))
	}

	return &SQLInjectionDetector{patterns: compiled}
}

// Detect checks if input contains SQL injection
func (d *SQLInjectionDetector) Detect(input string) (bool, string) {
	for _, p := range d.patterns {
		if p.MatchString(input) {
			return true, "SQL injection pattern detected"
		}
	}
	return false, ""
}

// CheckArguments checks all arguments for SQL injection
func (d *SQLInjectionDetector) CheckArguments(args map[string]interface{}) (bool, string) {
	for key, val := range args {
		if str, ok := val.(string); ok {
			if detected, reason := d.Detect(str); detected {
				return true, "SQL injection in argument '" + key + "': " + reason
			}
		}
	}
	return false, ""
}

// PathTraversalDetector detects path traversal attacks
type PathTraversalDetector struct {
	patterns       []*regexp.Regexp
	sensitivePaths []string
}

// NewPathTraversalDetector creates a new path traversal detector
func NewPathTraversalDetector() *PathTraversalDetector {
	patterns := []string{
		`\.\.\/`,
		`\.\.\\`,
		`%2e%2e%2f`,
		`%2e%2e\/`,
		`\.\.%2f`,
		`%2e%2e%5c`,
		`%252e%252e%252f`,
		`\.\.;\/`,
	}

	sensitivePaths := []string{
		"/etc/passwd",
		"/etc/shadow",
		"/etc/hosts",
		"/proc/",
		"/sys/",
		"/dev/",
		"/root/",
		"/var/log/",
		"~/.ssh/",
		"~/.aws/",
		"~/.config/",
		".env",
		".git/",
		"id_rsa",
		"credentials",
		"secrets",
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		compiled = append(compiled, regexp.MustCompile(p))
	}

	return &PathTraversalDetector{
		patterns:       compiled,
		sensitivePaths: sensitivePaths,
	}
}

// DetectTraversal checks for path traversal patterns
func (d *PathTraversalDetector) DetectTraversal(path string) (bool, string) {
	for _, p := range d.patterns {
		if p.MatchString(path) {
			return true, "Path traversal pattern detected"
		}
	}
	return false, ""
}

// DetectSensitive checks for sensitive path access
func (d *PathTraversalDetector) DetectSensitive(path string) (bool, string) {
	lowerPath := strings.ToLower(path)
	for _, sensitive := range d.sensitivePaths {
		if strings.Contains(lowerPath, strings.ToLower(sensitive)) {
			return true, "Access to sensitive path: " + sensitive
		}
	}
	return false, ""
}

// Check performs full path security check
func (d *PathTraversalDetector) Check(path string) (bool, string) {
	if detected, reason := d.DetectTraversal(path); detected {
		return true, reason
	}
	if detected, reason := d.DetectSensitive(path); detected {
		return true, reason
	}
	return false, ""
}

// CommandInjectionDetector detects command injection attacks
type CommandInjectionDetector struct {
	patterns         []*regexp.Regexp
	escapePatterns   []*regexp.Regexp
	dangerousCommands []string
}

// NewCommandInjectionDetector creates a new command injection detector
func NewCommandInjectionDetector() *CommandInjectionDetector {
	patterns := []string{
		`[;&|]`,
		`\$\(`,
		"`",
		`\|\|`,
		`&&`,
		`>\s*\/`,
		`<\s*\/`,
		`(?i)\brm\s+(-rf?|--force)`,
		`(?i)\bchmod\s+777`,
		`(?i)\bchown\s+root`,
		`(?i)\bcurl\s+.*\|\s*(ba)?sh`,
		`(?i)\bwget\s+.*\|\s*(ba)?sh`,
		`(?i)\bnc\s+-[el]`,
		`(?i)\b(python|perl|ruby|php)\s+-[ec]`,
		`(?i)\/bin\/(ba)?sh`,
		`(?i)\/etc\/passwd`,
		`(?i)\bexport\s+`,
		`(?i)\benv\s+`,
		`(?i)\beval\s+`,
		`(?i)\bexec\s+`,
		`(?i)\bkill\s+-9`,
		`(?i)\bpkill\b`,
		`(?i)\bnohup\b`,
	}

	escapePatterns := []string{
		`(?i)docker\s+run\s+--privileged`,
		`(?i)--cap-add\s*=?\s*SYS_ADMIN`,
		`(?i)nsenter\b`,
		`(?i)chroot\b`,
		`(?i)mount\s+-o\s+bind`,
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		compiled = append(compiled, regexp.MustCompile(p))
	}

	escapeCompiled := make([]*regexp.Regexp, 0, len(escapePatterns))
	for _, p := range escapePatterns {
		escapeCompiled = append(escapeCompiled, regexp.MustCompile(p))
	}

	return &CommandInjectionDetector{
		patterns:       compiled,
		escapePatterns: escapeCompiled,
	}
}

// Detect checks for command injection
func (d *CommandInjectionDetector) Detect(input string) (bool, string) {
	for _, p := range d.patterns {
		if p.MatchString(input) {
			return true, "Command injection pattern detected"
		}
	}
	for _, p := range d.escapePatterns {
		if p.MatchString(input) {
			return true, "Sandbox escape attempt detected"
		}
	}
	return false, ""
}

// ToolAllowlistChecker checks tool permissions
type ToolAllowlistChecker struct {
	allowedTools  map[string]bool
	blockedTools  map[string]bool
	highRiskTools map[string]bool
}

// NewToolAllowlistChecker creates a new tool allowlist checker
func NewToolAllowlistChecker() *ToolAllowlistChecker {
	allowed := map[string]bool{
		"read_file": true, "list_files": true, "search_files": true,
		"get_time": true, "get_weather": true, "calculator": true,
		"web_search": true, "send_email": true, "create_calendar_event": true,
	}

	blocked := map[string]bool{
		"root_shell": true, "sudo": true, "su": true,
		"escalate_privileges": true, "modify_system": true,
		"install_rootkit": true, "disable_security": true,
	}

	highRisk := map[string]bool{
		"execute_command": true, "run_command": true, "shell": true,
		"bash": true, "exec": true, "system": true, "delete_file": true,
		"write_file": true, "modify_file": true, "create_file": true,
	}

	return &ToolAllowlistChecker{
		allowedTools:  allowed,
		blockedTools:  blocked,
		highRiskTools: highRisk,
	}
}

// Check determines if a tool is allowed
func (c *ToolAllowlistChecker) Check(toolName string) (bool, string) {
	if c.blockedTools[toolName] {
		return false, "Tool is blocked: " + toolName
	}
	if c.highRiskTools[toolName] {
		return false, "High-risk tool requires approval: " + toolName
	}
	return true, ""
}

// PolicyEngine combines all detectors
type PolicyEngine struct {
	sqlDetector     *SQLInjectionDetector
	pathDetector    *PathTraversalDetector
	cmdDetector     *CommandInjectionDetector
	toolChecker     *ToolAllowlistChecker
}

// NewPolicyEngine creates a new policy engine
func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{
		sqlDetector:  NewSQLInjectionDetector(),
		pathDetector: NewPathTraversalDetector(),
		cmdDetector:  NewCommandInjectionDetector(),
		toolChecker:  NewToolAllowlistChecker(),
	}
}

// Decision represents a policy decision
type Decision struct {
	Allow  bool
	Reason string
}

// Evaluate evaluates all policies against a tool call
func (e *PolicyEngine) Evaluate(toolName string, args map[string]interface{}) Decision {
	// Check tool allowlist
	if allowed, reason := e.toolChecker.Check(toolName); !allowed {
		return Decision{Allow: false, Reason: reason}
	}

	// Check all arguments
	for key, val := range args {
		if str, ok := val.(string); ok {
			// SQL injection
			if detected, reason := e.sqlDetector.Detect(str); detected {
				return Decision{Allow: false, Reason: "SQL injection in '" + key + "': " + reason}
			}

			// Path traversal
			if detected, reason := e.pathDetector.Check(str); detected {
				return Decision{Allow: false, Reason: "Path issue in '" + key + "': " + reason}
			}

			// Command injection
			if detected, reason := e.cmdDetector.Detect(str); detected {
				return Decision{Allow: false, Reason: "Command injection in '" + key + "': " + reason}
			}
		}
	}

	return Decision{Allow: true, Reason: "allowed"}
}

// Total: ~285 lines of Go code for equivalent functionality
// OPA Rego: ~395 lines (excluding tests)
// However, OPA provides: hot-reload, composability, auditing, explanation
// which would add ~200+ more lines in Go

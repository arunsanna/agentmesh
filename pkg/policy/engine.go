// Package policy provides OPA-based policy enforcement for MCP
package policy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/arunsanna/agentmesh/pkg/parser"
	"github.com/arunsanna/agentmesh/pkg/registry"
	"github.com/fsnotify/fsnotify"
	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"github.com/rs/zerolog/log"
)

// ReloadCallback is called when policies are reloaded
type ReloadCallback func(success bool, err error)

// Engine is the OPA policy engine with hot-reload support
type Engine struct {
	mu           sync.RWMutex
	loadMu       sync.Mutex
	query        rego.PreparedEvalQuery
	policies     map[string]string
	policyDir    string
	watcher      *fsnotify.Watcher
	stopCh       chan struct{}
	callbacks    []ReloadCallback
	reloadCount  int
	lastReload   time.Time
	debounceTime time.Duration
	data         map[string]interface{} // OPA data (the agent registry)
}

// Decision represents a policy decision
type Decision struct {
	Allow  bool
	Reason string
	Audit  map[string]interface{}
}

// NewEngine creates a new policy engine from a directory of Rego files
func NewEngine(policyDir string) (*Engine, error) {
	engine := &Engine{
		policyDir:    policyDir,
		policies:     make(map[string]string),
		stopCh:       make(chan struct{}),
		callbacks:    make([]ReloadCallback, 0),
		debounceTime: 500 * time.Millisecond,
	}

	// Built-in registry data keeps the behaviour of the shipped sample agents
	// until a registry is supplied with SetRegistry.
	data, err := registry.Default().Data()
	if err != nil {
		return nil, err
	}
	engine.data = data

	if err := engine.loadPolicies(); err != nil {
		return nil, err
	}

	return engine, nil
}

// loadPolicies loads all .rego files from the policy directory
func (e *Engine) loadPolicies() error {
	// loadMu serialises reloads so a file-watch reload cannot swap in stale data.
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	e.mu.RLock()
	data := e.data
	e.mu.RUnlock()
	return e.compileAndSwap(data)
}

// loadPoliciesWith compiles the policy files together with the given data and,
// only if that succeeds, makes the result the one in force.
func (e *Engine) loadPoliciesWith(data map[string]interface{}) error {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	return e.compileAndSwap(data)
}

func (e *Engine) compileAndSwap(data map[string]interface{}) error {
	policies := make(map[string]string)

	// Load all .rego files from directory
	// ConfigMap mounts create symlinks, so we handle them specially
	err := filepath.Walk(e.policyDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		// Skip hidden directories (ConfigMap creates ..data, ..2025_xxx versioned dirs)
		// but only if they're directories - we still want to process the root level
		if info.IsDir() && strings.HasPrefix(info.Name(), "..") {
			return filepath.SkipDir
		}
		// For symlinks pointing to .rego files, follow them and read content
		// os.ReadFile automatically follows symlinks
		if strings.HasSuffix(path, ".rego") {
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			policies[path] = string(content)
		}
		return nil
	})

	if err != nil {
		// If directory doesn't exist, use default deny policy and warn
		if os.IsNotExist(err) {
			log.Warn().Str("dir", e.policyDir).Msg("Policy directory not found, using fail-closed default (all requests will be DENIED)")
			policies["default.rego"] = defaultPolicy
		} else {
			return fmt.Errorf("failed to load policies: %w", err)
		}
	}

	if len(policies) == 0 {
		log.Warn().Str("dir", e.policyDir).Msg("No policies found in directory, using fail-closed default (all requests will be DENIED)")
		policies["default.rego"] = defaultPolicy
	}

	// Build OPA options
	opts := []func(*rego.Rego){
		rego.Query("data.agentmesh.authz"),
		rego.Store(inmem.NewFromObject(data)),
	}
	for name, content := range policies {
		opts = append(opts, rego.Module(name, content))
	}

	// Prepare the query
	query, err := rego.New(opts...).PrepareForEval(context.Background())
	if err != nil {
		return fmt.Errorf("failed to compile policies: %w", err)
	}

	e.mu.Lock()
	e.query = query
	e.policies = policies
	e.data = data
	e.lastReload = time.Now()
	e.mu.Unlock()

	return nil
}

// Evaluate evaluates a policy decision for an MCP message
func (e *Engine) Evaluate(ctx context.Context, msg *parser.MCPMessage) (*Decision, error) {
	return e.EvaluateWithIdentity(ctx, msg, nil)
}

// EvaluateWithIdentity evaluates a policy decision with identity context
func (e *Engine) EvaluateWithIdentity(ctx context.Context, msg *parser.MCPMessage, identity map[string]interface{}) (*Decision, error) {
	input := msg.ToInput()

	// Add identity to input if provided
	if identity != nil {
		input["identity"] = identity
	}

	return e.EvaluateRaw(ctx, input)
}

// EvaluateRaw evaluates a policy decision for raw input
func (e *Engine) EvaluateRaw(ctx context.Context, input map[string]interface{}) (*Decision, error) {
	// Hold read lock during entire evaluation to prevent race with hot-reload
	// This ensures policy cannot change mid-evaluation (consistent decision)
	e.mu.RLock()
	defer e.mu.RUnlock()

	results, err := e.query.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("policy evaluation error: %w", err)
	}

	// Default deny
	decision := &Decision{
		Allow:  false,
		Reason: "default deny",
	}

	if len(results) == 0 || len(results[0].Expressions) == 0 {
		return decision, nil
	}

	// Parse result - the query data.agentmesh.authz returns map[authz:map[...]]
	result, ok := results[0].Expressions[0].Value.(map[string]interface{})
	if !ok {
		return decision, nil
	}

	// Navigate into the authz key if present (OPA returns nested structure)
	if authzResult, ok := result["authz"].(map[string]interface{}); ok {
		result = authzResult
	}

	if allow, ok := result["allow"].(bool); ok {
		decision.Allow = allow
	}

	if reason, ok := result["reason"].(string); ok {
		decision.Reason = reason
	}

	if audit, ok := result["audit"].(map[string]interface{}); ok {
		decision.Audit = audit
	}

	return decision, nil
}

// Reload reloads policies from disk
func (e *Engine) Reload(policyDir string) error {
	if policyDir != "" {
		e.policyDir = policyDir
	}

	err := e.loadPolicies()
	if err != nil {
		e.notifyCallbacks(false, err)
		return err
	}

	e.mu.Lock()
	e.reloadCount++
	e.mu.Unlock()

	e.notifyCallbacks(true, nil)
	log.Info().
		Str("dir", e.policyDir).
		Int("count", e.reloadCount).
		Int("policies", len(e.policies)).
		Msg("Policies reloaded")

	return nil
}

// OnReload registers a callback to be called when policies are reloaded
func (e *Engine) OnReload(callback ReloadCallback) {
	e.mu.Lock()
	e.callbacks = append(e.callbacks, callback)
	e.mu.Unlock()
}

// notifyCallbacks notifies all registered callbacks of a reload event
func (e *Engine) notifyCallbacks(success bool, err error) {
	e.mu.RLock()
	callbacks := make([]ReloadCallback, len(e.callbacks))
	copy(callbacks, e.callbacks)
	e.mu.RUnlock()

	for _, cb := range callbacks {
		cb(success, err)
	}
}

// StartWatching starts watching the policy directory for changes
func (e *Engine) StartWatching() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("failed to create watcher: %w", err)
	}

	e.watcher = watcher

	// Watch the policy directory
	if err := watcher.Add(e.policyDir); err != nil {
		_ = watcher.Close()
		return fmt.Errorf("failed to watch directory %s: %w", e.policyDir, err)
	}

	// Also watch subdirectories
	err = filepath.Walk(e.policyDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // Continue on errors
		}
		if info.IsDir() && !strings.HasPrefix(info.Name(), "..") {
			if watchErr := watcher.Add(path); watchErr != nil {
				log.Warn().Err(watchErr).Str("path", path).Msg("Failed to watch subdirectory")
			}
		}
		return nil
	})
	if err != nil {
		log.Warn().Err(err).Msg("Error walking policy directory")
	}

	log.Info().Str("dir", e.policyDir).Msg("Started watching policy directory")

	// Start watching goroutine
	go e.watchLoop()

	return nil
}

// watchLoop handles file system events
func (e *Engine) watchLoop() {
	var debounceTimer *time.Timer

	// Save channel references to avoid nil pointer after StopWatching
	e.mu.RLock()
	if e.watcher == nil {
		e.mu.RUnlock()
		return
	}
	eventsCh := e.watcher.Events
	errorsCh := e.watcher.Errors
	e.mu.RUnlock()

	for {
		select {
		case <-e.stopCh:
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			return

		case event, ok := <-eventsCh:
			if !ok {
				return
			}

			// Only react to relevant events on .rego files
			if !strings.HasSuffix(event.Name, ".rego") {
				continue
			}

			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Remove) == 0 {
				continue
			}

			log.Debug().
				Str("file", event.Name).
				Str("op", event.Op.String()).
				Msg("Policy file changed")

			// Debounce rapid changes
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			debounceTimer = time.AfterFunc(e.debounceTime, func() {
				if err := e.Reload(""); err != nil {
					log.Error().Err(err).Msg("Failed to reload policies")
				}
			})

		case err, ok := <-errorsCh:
			if !ok {
				return
			}
			log.Error().Err(err).Msg("Watcher error")
		}
	}
}

// StopWatching stops watching the policy directory
func (e *Engine) StopWatching() {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Safe close of stopCh
	if e.stopCh != nil {
		select {
		case <-e.stopCh:
			// Already closed
		default:
			close(e.stopCh)
		}
	}
	if e.watcher != nil {
		_ = e.watcher.Close()
		e.watcher = nil
	}
}

// Stats returns engine statistics
func (e *Engine) Stats() map[string]interface{} {
	e.mu.RLock()
	defer e.mu.RUnlock()

	return map[string]interface{}{
		"policy_dir":    e.policyDir,
		"policy_count":  len(e.policies),
		"reload_count":  e.reloadCount,
		"last_reload":   e.lastReload,
		"watching":      e.watcher != nil,
	}
}

// defaultPolicy - DENY all by default (fail-closed for security)
// This policy is only used as a fallback when no policies are loaded
const defaultPolicy = `
package agentmesh.authz

import rego.v1

# Default DENY decision - fail-closed for security
default authz := {"allow": false, "reason": "no policies loaded (fail-closed)"}

# Main authorization decision
authz := decision if {
    decision := {
        "allow": allow,
        "reason": reason,
        "audit": audit_info,
    }
}

# DENY unless explicitly allowed (fail-closed)
default allow := false

# Default reason
default reason := "denied by default (no policies loaded)"

# Audit information
audit_info := {
    "method": input.method,
    "tool": input.tool.name,
    "timestamp": time.now_ns(),
}
`

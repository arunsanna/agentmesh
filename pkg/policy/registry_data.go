package policy

import (
	"fmt"
	"sort"

	"github.com/arunsanna/agentmesh/pkg/registry"
)

// SetRegistry makes r the agent registry the policies read as data.
// The policies are recompiled against it; if that fails, the previous
// registry and policies stay in force and the error is returned.
// The next evaluation after a nil return is decided under the new registry.
func (e *Engine) SetRegistry(r *registry.Registry) error {
	if err := r.Validate(); err != nil {
		return err
	}
	data, err := r.Data()
	if err != nil {
		return fmt.Errorf("encode registry: %w", err)
	}
	if err := e.loadPoliciesWith(data); err != nil {
		return err
	}
	return nil
}

// PolicyFiles returns the paths of the loaded policy files, sorted.
func (e *Engine) PolicyFiles() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	files := make([]string, 0, len(e.policies))
	for name := range e.policies {
		files = append(files, name)
	}
	sort.Strings(files)
	return files
}

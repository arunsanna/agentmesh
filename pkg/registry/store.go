package registry

import (
	"errors"
	"fmt"
	"sort"
	"sync"
)

// Errors returned by Store operations; the admin API maps them to status codes.
var (
	ErrNotFound = errors.New("agent not found")
	ErrExists   = errors.New("agent already exists")
)

// validationError marks errors caused by invalid input.
type validationError struct{ err error }

func (v validationError) Error() string { return v.err.Error() }
func (v validationError) Unwrap() error { return v.err }

// IsValidation reports whether err was caused by invalid input.
func IsValidation(err error) bool {
	var v validationError
	return errors.As(err, &v)
}

// Applier receives a validated registry and makes it the one in force.
// It is implemented by the policy engine.
type Applier interface {
	SetRegistry(r *Registry) error
}

// Store keeps the registry in memory, persists every change to a file and
// applies it to the policy engine. Changes are serialised.
type Store struct {
	mu      sync.Mutex
	path    string
	current *Registry
	applier Applier
	save    func(string, *Registry) error
}

// NewStore creates a store for the registry loaded from path. The caller is
// expected to have applied initial to the engine already.
func NewStore(path string, initial *Registry, applier Applier) *Store {
	return &Store{path: path, current: initial.Clone(), applier: applier, save: Save}
}

// Path returns the registry file path.
func (s *Store) Path() string { return s.path }

// Snapshot returns a copy of the registry in force.
func (s *Store) Snapshot() *Registry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current.Clone()
}

// AgentIDs returns the registered agent ids, sorted.
func (s *Store) AgentIDs() []string {
	snap := s.Snapshot()
	ids := make([]string, 0, len(snap.Agents))
	for id := range snap.Agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Get returns one agent's rule.
func (s *Store) Get(id string) (Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rule, ok := s.current.Agents[id]
	if !ok {
		return Rule{}, ErrNotFound
	}
	return rule.clone(), nil
}

// Create registers a new agent.
func (s *Store) Create(id string, rule Rule) error {
	return s.mutate(func(r *Registry) error {
		if err := ValidateAgentID(id, r.TrustedDomain); err != nil {
			return err
		}
		if _, ok := r.Agents[id]; ok {
			return ErrExists
		}
		r.Agents[id] = rule
		return nil
	})
}

// Update replaces an existing agent's rule.
func (s *Store) Update(id string, rule Rule) error {
	return s.mutate(func(r *Registry) error {
		if _, ok := r.Agents[id]; !ok {
			return ErrNotFound
		}
		r.Agents[id] = rule
		return nil
	})
}

// Delete removes an agent.
func (s *Store) Delete(id string) error {
	return s.mutate(func(r *Registry) error {
		if _, ok := r.Agents[id]; !ok {
			return ErrNotFound
		}
		delete(r.Agents, id)
		return nil
	})
}

// SetDefault replaces the rule applied to unknown agents.
func (s *Store) SetDefault(rule Rule) error {
	return s.mutate(func(r *Registry) error {
		r.DefaultAgentPolicy = rule
		return nil
	})
}

// mutate applies fn to a copy, validates, writes the file atomically and then
// applies the result to the engine. If the engine rejects it, the previous file
// content is restored. On any error the previous registry stays in force.
func (s *Store) mutate(fn func(*Registry) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.current.Clone()
	if err := fn(next); err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrExists) {
			return err
		}
		return validationError{err}
	}
	next.normalize()
	if err := next.Validate(); err != nil {
		return validationError{err}
	}
	if err := s.save(s.path, next); err != nil {
		return fmt.Errorf("save registry: %w", err)
	}
	if err := s.applier.SetRegistry(next); err != nil {
		if rbErr := s.save(s.path, s.current); rbErr != nil {
			return fmt.Errorf("apply registry: %w (restoring the previous file also failed: %v)", err, rbErr)
		}
		return fmt.Errorf("apply registry: %w", err)
	}
	s.current = next
	return nil
}

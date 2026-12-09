// Package identity provides SPIFFE-based workload identity with user binding
package identity

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// Client provides SPIFFE identity management with user-agent binding
type Client struct {
	mu           sync.RWMutex
	socketPath   string
	trustDomain  spiffeid.TrustDomain
	source       *workloadapi.X509Source
	initialized  bool
	bindings     map[string]*UserBinding
	bindingsMu   sync.RWMutex
	cleanupDone  chan struct{}
}

// UserBinding represents a user-to-agent binding for attenuated delegation
type UserBinding struct {
	UserID      string
	AgentID     string
	Permissions []string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Attestation string
}

// AgentIdentity represents an agent's verified identity
type AgentIdentity struct {
	SPIFFEID    string
	UserID      string
	Permissions []string
	TrustDomain string
	WorkloadID  string
	Attested    bool
	Certificate *x509.Certificate
}

// NewClient creates a new SPIFFE client
func NewClient(socketPath string) *Client {
	return &Client{
		socketPath:  socketPath,
		bindings:    make(map[string]*UserBinding),
		cleanupDone: make(chan struct{}),
	}
}

// Connect connects to the SPIFFE Workload API
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.initialized {
		return nil
	}

	var opts []workloadapi.X509SourceOption
	if c.socketPath != "" {
		opts = append(opts, workloadapi.WithClientOptions(workloadapi.WithAddr(c.socketPath)))
	}

	source, err := workloadapi.NewX509Source(ctx, opts...)
	if err != nil {
		return fmt.Errorf("failed to create X509 source: %w", err)
	}

	// Get the trust domain from the SVID
	svid, err := source.GetX509SVID()
	if err == nil {
		c.trustDomain = svid.ID.TrustDomain()
	}

	c.source = source
	c.initialized = true
	log.Info().Str("trust_domain", c.trustDomain.String()).Msg("SPIFFE client connected")
	return nil
}

// ConnectWithFallback connects or falls back to mock mode
func (c *Client) ConnectWithFallback(ctx context.Context) error {
	err := c.Connect(ctx)
	if err != nil {
		log.Warn().Err(err).Msg("SPIFFE unavailable, using mock identity mode")
		c.mu.Lock()
		c.initialized = true
		c.mu.Unlock()
	}
	return nil
}

// GetIdentity returns the current SPIFFE identity info
func (c *Client) GetIdentity() (*AgentIdentity, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.initialized || c.source == nil {
		// Mock mode - return mock identity
		td := "mock.local"
		if c.trustDomain.String() != "" {
			td = c.trustDomain.String()
		}
		return &AgentIdentity{
			SPIFFEID:    fmt.Sprintf("spiffe://%s/mock/agent", td),
			TrustDomain: td,
			WorkloadID:  "mock-agent",
			Attested:    false,
		}, nil
	}

	svid, err := c.source.GetX509SVID()
	if err != nil {
		return nil, err
	}

	id := svid.ID
	return &AgentIdentity{
		SPIFFEID:    id.String(),
		TrustDomain: id.TrustDomain().String(),
		WorkloadID:  extractWorkloadID(id.Path()),
		Attested:    true,
		Certificate: svid.Certificates[0],
	}, nil
}

// Close closes the SPIFFE client
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Stop the cleanup goroutine
	select {
	case <-c.cleanupDone:
		// Already closed
	default:
		close(c.cleanupDone)
	}

	if c.source != nil {
		return c.source.Close()
	}
	return nil
}

// TrustDomain returns the configured trust domain
func (c *Client) TrustDomain() spiffeid.TrustDomain {
	return c.trustDomain
}

// ValidateIdentity validates an agent's identity and returns enriched info
func (c *Client) ValidateIdentity(ctx context.Context, spiffeID string) (*AgentIdentity, error) {
	id, err := spiffeid.FromString(spiffeID)
	if err != nil {
		return nil, fmt.Errorf("invalid SPIFFE ID: %w", err)
	}

	// Only validate trust domain if we have one set (not in mock mode)
	if c.trustDomain.String() != "" && id.TrustDomain() != c.trustDomain {
		return nil, fmt.Errorf("trust domain mismatch: got %s, expected %s",
			id.TrustDomain(), c.trustDomain)
	}

	workloadID := extractWorkloadID(id.Path())
	identity := &AgentIdentity{
		SPIFFEID:    spiffeID,
		TrustDomain: id.TrustDomain().String(),
		WorkloadID:  workloadID,
		Attested:    true,
	}

	// Check for user binding
	c.bindingsMu.RLock()
	if binding, ok := c.bindings[workloadID]; ok {
		if time.Now().Before(binding.ExpiresAt) {
			identity.UserID = binding.UserID
			identity.Permissions = binding.Permissions
		}
	}
	c.bindingsMu.RUnlock()

	return identity, nil
}

// BindUserToAgent creates a user-to-agent binding for attenuated delegation
func (c *Client) BindUserToAgent(userID, agentID string, permissions []string, ttl time.Duration) error {
	c.bindingsMu.Lock()
	defer c.bindingsMu.Unlock()

	c.bindings[agentID] = &UserBinding{
		UserID:      userID,
		AgentID:     agentID,
		Permissions: permissions,
		CreatedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(ttl),
		Attestation: "direct_binding",
	}

	log.Info().Str("user", userID).Str("agent", agentID).Msg("User-agent binding created")
	return nil
}

// GetBinding returns the current binding for an agent
func (c *Client) GetBinding(agentID string) (*UserBinding, bool) {
	c.bindingsMu.RLock()
	defer c.bindingsMu.RUnlock()

	binding, ok := c.bindings[agentID]
	if !ok || time.Now().After(binding.ExpiresAt) {
		return nil, false
	}
	return binding, true
}

// RevokeBinding removes a user-agent binding
func (c *Client) RevokeBinding(agentID string) {
	c.bindingsMu.Lock()
	defer c.bindingsMu.Unlock()
	delete(c.bindings, agentID)
	log.Info().Str("agent", agentID).Msg("User-agent binding revoked")
}

// CleanupExpiredBindings removes expired bindings
func (c *Client) CleanupExpiredBindings() int {
	c.bindingsMu.Lock()
	defer c.bindingsMu.Unlock()

	now := time.Now()
	count := 0
	for agentID, binding := range c.bindings {
		if now.After(binding.ExpiresAt) {
			delete(c.bindings, agentID)
			count++
		}
	}
	return count
}

// StartBindingCleanup starts periodic cleanup of expired bindings
func (c *Client) StartBindingCleanup(interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-c.cleanupDone:
				return
			case <-ticker.C:
				count := c.CleanupExpiredBindings()
				if count > 0 {
					log.Debug().Int("count", count).Msg("Cleaned up expired bindings")
				}
			}
		}
	}()
}

func extractWorkloadID(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 4 && parts[0] == "ns" && parts[2] == "sa" {
		return parts[3]
	}
	if len(parts) >= 2 && parts[0] == "workload" {
		return parts[1]
	}
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return path
}

// IdentityContext holds identity information for policy evaluation
type IdentityContext struct {
	AgentIdentity *AgentIdentity
	UserBinding   *UserBinding
	RequestTime   time.Time
}

// ToMap converts identity context to a map for OPA policy input
func (ic *IdentityContext) ToMap() map[string]interface{} {
	result := map[string]interface{}{"request_time": ic.RequestTime.Unix()}
	if ic.AgentIdentity != nil {
		result["agent"] = map[string]interface{}{
			"spiffe_id":    ic.AgentIdentity.SPIFFEID,
			"trust_domain": ic.AgentIdentity.TrustDomain,
			"workload_id":  ic.AgentIdentity.WorkloadID,
			"attested":     ic.AgentIdentity.Attested,
		}
	}
	if ic.UserBinding != nil {
		result["user"] = map[string]interface{}{
			"user_id":     ic.UserBinding.UserID,
			"permissions": ic.UserBinding.Permissions,
			"expires_at":  ic.UserBinding.ExpiresAt.Unix(),
		}
	}
	return result
}

package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/arunsanna/agentmesh/pkg/policy"
	"github.com/arunsanna/agentmesh/pkg/registry"
	"github.com/rs/zerolog/log"
)

// Options configure the registry and the admin console.
type Options struct {
	RegistryPath string // --registry: JSON registry file; empty keeps the built-in default
	Addr         string // --admin: admin listen address; empty keeps the console off
	TokenFile    string // --admin-token-file
}

// Configure loads the registry into the policy engine and, when Addr is set,
// starts the admin console. It returns a function that stops the console.
// It fails, so the proxy refuses to start, when the registry is invalid, when
// the console is on without a token, or when it is on without a registry file
// to save changes to.
func Configure(opts Options, engine *policy.Engine) (func(), error) {
	noop := func() {}

	var reg *registry.Registry
	if opts.RegistryPath != "" {
		r, err := registry.Load(opts.RegistryPath)
		if err != nil {
			return noop, err
		}
		if err := engine.SetRegistry(r); err != nil {
			return noop, fmt.Errorf("apply registry: %w", err)
		}
		reg = r
		log.Info().Str("path", opts.RegistryPath).Int("agents", len(r.Agents)).Msg("Loaded agent registry")
	}

	if opts.Addr == "" {
		return noop, nil
	}
	token, err := LoadToken(opts.TokenFile, os.Getenv)
	if err != nil {
		return noop, err
	}
	if reg == nil {
		return noop, errors.New("the admin console needs --registry, the file that changes are saved to")
	}
	addr, err := NormalizeAddr(opts.Addr)
	if err != nil {
		return noop, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return noop, fmt.Errorf("admin listen: %w", err)
	}

	store := registry.NewStore(opts.RegistryPath, reg, engine)
	srv := NewServer(addr, Handler(token, store, engine, WithEvaluator(engine)))
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error().Err(err).Msg("Admin console stopped")
		}
	}()
	log.Info().Str("addr", ln.Addr().String()).Msg("Admin console enabled (bearer token required)")
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}, nil
}
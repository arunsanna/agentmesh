// Package admin serves the AgentMesh admin API and the embedded web console.
package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
)

// TokenEnv is the environment variable that can carry the admin token.
const TokenEnv = "AGENTMESH_ADMIN_TOKEN"

// MinTokenLength is the shortest token the proxy accepts.
const MinTokenLength = 16

// LoadToken reads the admin token from a file (preferred) or from the
// environment. There is no default and no command-line value.
func LoadToken(file string, getenv func(string) string) (string, error) {
	var tok string
	switch {
	case file != "":
		b, err := os.ReadFile(file) // #nosec G304 -- operator supplied path
		if err != nil {
			return "", fmt.Errorf("read admin token file: %w", err)
		}
		tok = strings.TrimSpace(string(b))
	case getenv != nil && getenv(TokenEnv) != "":
		tok = strings.TrimSpace(getenv(TokenEnv))
	default:
		return "", fmt.Errorf("admin console is enabled but no token is configured: set --admin-token-file or %s", TokenEnv)
	}
	if len(tok) < MinTokenLength {
		return "", fmt.Errorf("admin token must be at least %d characters", MinTokenLength)
	}
	return tok, nil
}

// NormalizeAddr turns a bare port (":9443" or "9443") into a loopback address.
// An explicit host is kept as given.
func NormalizeAddr(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", errors.New("empty admin address")
	}
	if !strings.Contains(addr, ":") {
		addr = ":" + addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid admin address %q: %w", addr, err)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

// requireToken wraps h so that every request needs the bearer token.
// The comparison is constant time and the token is never logged.
func requireToken(token string, h http.Handler) http.Handler {
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := bearer(r.Header.Get("Authorization"))
		sum := sha256.Sum256([]byte(got))
		if !ok || subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agentmesh-admin"`)
			writeError(w, http.StatusUnauthorized, "missing or invalid bearer token")
			return
		}
		h.ServeHTTP(w, r)
	})
}

func bearer(h string) (string, bool) {
	const p = "bearer "
	if len(h) <= len(p) || !strings.EqualFold(h[:len(p)], p) {
		return "", false
	}
	return strings.TrimSpace(h[len(p):]), true
}

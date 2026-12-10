package admin

import (
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"time"

	"github.com/arunsanna/agentmesh/pkg/registry"
)

// static holds the console. dist/ is the output of the Node build and is not
// committed; fallback.html is the committed page used when it is absent.
//
//go:embed all:static
var webFS embed.FS

// Store is the registry operations the API needs (implemented by registry.Store).
type Store interface {
	Snapshot() *registry.Registry
	Get(id string) (registry.Rule, error)
	Create(id string, rule registry.Rule) error
	Update(id string, rule registry.Rule) error
	Delete(id string) error
	SetDefault(rule registry.Rule) error
}

// PolicyFiles lists the loaded policy files (implemented by the policy engine).
type PolicyFiles interface {
	PolicyFiles() []string
}

const maxBody = 64 << 10

// Handler builds the admin HTTP handler. Every /api/ route requires the bearer
// token. Only the static console shell (no data) is served without it, so the
// login screen can load.
func Handler(token string, store Store, files PolicyFiles, opts ...Option) http.Handler {
	api := http.NewServeMux()
	a := &handlers{store: store, files: files}
	for _, o := range opts {
		o(a)
	}
	api.HandleFunc("GET /api/agents", a.listOrGet)
	api.HandleFunc("POST /api/agents", a.create)
	api.HandleFunc("PUT /api/agents", a.update)
	api.HandleFunc("DELETE /api/agents", a.remove)
	api.HandleFunc("GET /api/default-policy", a.getDefault)
	api.HandleFunc("PUT /api/default-policy", a.setDefault)
	api.HandleFunc("GET /api/policy-files", a.policyFiles)
	api.HandleFunc("GET /api/info", a.info)
	api.HandleFunc("POST /api/evaluate", a.evaluate)
	api.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "no such route")
	})

	mux := http.NewServeMux()
	mux.Handle("/api/", requireToken(token, api))
	mountStatic(mux)
	return secure(mux)
}

// mountStatic serves the built console from static/dist when it was embedded,
// and otherwise the small fallback page at /. Neither holds any data.
func mountStatic(mux *http.ServeMux) {
	root, _ := fs.Sub(webFS, "static")
	if _, err := fs.Stat(root, "dist/index.html"); err == nil {
		dist, _ := fs.Sub(root, "dist")
		files := http.FileServerFS(dist)
		mux.Handle("GET /{$}", files)
		mux.Handle("GET /assets/", files)
		mux.Handle("GET /favicon.svg", files)
		return
	}
	page, _ := fs.ReadFile(root, "fallback.html")
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
}

// secure adds headers that keep the console self-contained and uncached.
func secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// NewServer returns an http.Server for the admin handler with timeouts set.
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// decode reads a size-limited JSON body, rejecting unknown fields.
func decode(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "invalid JSON body: trailing data")
		return false
	}
	return true
}
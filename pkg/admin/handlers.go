package admin

import (
	"errors"
	"net/http"
	"sort"

	"github.com/arunsanna/agentmesh/pkg/registry"
)

type handlers struct {
	store Store
	files PolicyFiles
	eval  Evaluator
}

// agentView is an agent id with its rule, as returned by the API.
type agentView struct {
	ID string `json:"id"`
	registry.Rule
}

// createBody is the body of POST /api/agents.
type createBody struct {
	ID string `json:"id"`
	registry.Rule
}

// fail maps a store error to a status code. Validation errors are the
// caller's fault (400); anything else is a failed save or reload (500) and
// the previous registry stays in force.
func fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, registry.ErrExists):
		writeError(w, http.StatusConflict, err.Error())
	case registry.IsValidation(err):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error()+" (previous registry remains in force)")
	}
}

func (a *handlers) listOrGet(w http.ResponseWriter, r *http.Request) {
	if id := r.URL.Query().Get("id"); id != "" {
		rule, err := a.store.Get(id)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, agentView{ID: id, Rule: rule})
		return
	}
	snap := a.store.Snapshot()
	ids := make([]string, 0, len(snap.Agents))
	for id := range snap.Agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]agentView, 0, len(ids))
	for _, id := range ids {
		out = append(out, agentView{ID: id, Rule: snap.Agents[id]})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"trusted_domain": snap.TrustedDomain,
		"agents":         out,
	})
}

func (a *handlers) create(w http.ResponseWriter, r *http.Request) {
	var b createBody
	if !decode(w, r, &b) {
		return
	}
	rule := b.Rule
	if err := a.store.Create(b.ID, rule); err != nil {
		fail(w, err)
		return
	}
	got, _ := a.store.Get(b.ID)
	writeJSON(w, http.StatusCreated, agentView{ID: b.ID, Rule: got})
}

func (a *handlers) update(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "query parameter id is required")
		return
	}
	var rule registry.Rule
	if !decode(w, r, &rule) {
		return
	}
	if err := a.store.Update(id, rule); err != nil {
		fail(w, err)
		return
	}
	got, _ := a.store.Get(id)
	writeJSON(w, http.StatusOK, agentView{ID: id, Rule: got})
}

func (a *handlers) remove(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "query parameter id is required")
		return
	}
	if err := a.store.Delete(id); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *handlers) getDefault(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.store.Snapshot().DefaultAgentPolicy)
}

func (a *handlers) setDefault(w http.ResponseWriter, r *http.Request) {
	var rule registry.Rule
	if !decode(w, r, &rule) {
		return
	}
	if err := a.store.SetDefault(rule); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a.store.Snapshot().DefaultAgentPolicy)
}

func (a *handlers) policyFiles(w http.ResponseWriter, _ *http.Request) {
	files := a.files.PolicyFiles()
	if files == nil {
		files = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"files": files})
}
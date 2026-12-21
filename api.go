package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"

	"gitlab.gutocarvalho.net/open/gcn/goweb/api"
	"gitlab.gutocarvalho.net/open/gcn/goweb/auth"
)

// The API (/api/v1) follows goweb's API standard (docs/api-standard.md there, decisions 0008
// and 0009): reads with a token or a signed-in session, writes only with a Bearer token holding
// the route's scope (never a session: the API has no CSRF). openapi.yaml is the contract: served
// at /api/v1/openapi.json, shown on /api-docs, and held against the routes by api_test.go.
// Change both together.

//go:embed openapi.yaml
var openapiDoc []byte

const (
	scopeNotes = "notes:write"
	maxAPIBody = 64 << 10
)

// apiRoutes registers the API and returns its router (the tests hold its routes against
// openapi.yaml).
func (s *server) apiRoutes(mux *http.ServeMux) *api.Router {
	read := func(h http.Handler) http.Handler { return s.auth.RequireToken(s.tokens, auth.Viewer, h) }
	write := func(h http.HandlerFunc) http.Handler { return s.auth.RequireScope(s.tokens, scopeNotes, h) }
	r := api.NewRouter(mux, read) // unknown /api/v1 paths: JSON 404, still behind the guard
	r.Handle("GET /health", read(http.HandlerFunc(s.apiHealth)))
	r.Handle("GET /notes", read(http.HandlerFunc(s.apiNotes)))
	r.Handle("POST /notes", write(s.apiNoteCreate))
	r.Handle("DELETE /notes/{id}", write(s.apiNoteDelete))
	if err := r.ServeSpec(openapiDoc); err != nil {
		panic(err) // the embedded document is checked by the tests
	}
	return r
}

func (s *server) apiFail(w http.ResponseWriter, what string, err error) {
	log.Printf("api %s: %v", what, err)
	api.Error(w, http.StatusInternalServerError, api.CodeInternal, "internal error, logged")
}

type apiNote struct {
	ID        int64   `json:"id"`
	Text      string  `json:"text"`
	CreatedBy string  `json:"created_by"`
	CreatedAt *string `json:"created_at"`
}

func apiNoteOf(n note) apiNote {
	return apiNote{ID: n.ID, Text: n.Body, CreatedBy: n.CreatedBy, CreatedAt: api.Time(n.CreatedAt)}
}

// GET /api/v1/health: the database, the worker's pulse and the config file.
func (s *server) apiHealth(w http.ResponseWriter, r *http.Request) {
	h := api.Health{App: appName, Version: version, Checks: map[string]api.Check{}}
	now := s.now()
	if err := s.st.db.PingContext(r.Context()); err != nil {
		log.Printf("health: database: %v", err)
		h.Checks["database"] = api.Check{Status: api.StatusDown, Detail: "unreachable"}
	} else {
		h.Checks["database"] = api.Check{Status: api.StatusOK, At: api.Time(now)}
	}
	seen, err := s.st.jobs.WorkerLastSeen()
	switch {
	case err != nil:
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "unknown"}
	case seen.IsZero():
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "has not run yet"}
	case now.Sub(seen) > 3*workerTick:
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "late", At: api.Time(seen)}
	default:
		h.Checks["worker"] = api.Check{Status: api.StatusOK, At: api.Time(seen)}
	}
	if s.rl != nil {
		_, st := s.rl.Current()
		c := api.Check{Status: api.StatusOK, At: api.Time(st.LoadedAt)}
		if st.Err != nil || st.FromLastGood {
			c = api.Check{Status: api.StatusDegraded, Detail: "the file was refused; the last good one is in use", At: api.Time(st.LoadedAt)}
		}
		h.Checks["config"] = c
	}
	api.WriteHealth(w, h)
}

// GET /api/v1/notes?limit=50&offset=0: newest first.
func (s *server) apiNotes(w http.ResponseWriter, r *http.Request) {
	pg, err := api.ParsePage(r)
	if err != nil {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, err.Error())
		return
	}
	ns, total, err := s.st.notes(r.Context(), pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "notes", err)
		return
	}
	out := []apiNote{}
	for _, n := range ns {
		out = append(out, apiNoteOf(n))
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Notes []apiNote `json:"notes"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

// who names the token that wrote, for created_by.
func who(r *http.Request) string {
	if t, ok := auth.TokenFrom(r); ok {
		return "token:" + t.Name
	}
	return "token"
}

// POST /api/v1/notes {"text": "..."}: needs notes:write.
func (s *server) apiNoteCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string `json:"text"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAPIBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		api.Error(w, http.StatusBadRequest, api.CodeBadJSON, `one JSON object: {"text": "..."}`)
		return
	}
	text, bad := checkNote(body.Text, s.settings().maxLength)
	if bad != "" {
		api.Fail(w, http.StatusUnprocessableEntity, api.Problem{Error: api.CodeInvalid, Message: "the note did not pass",
			Fields: []api.FieldError{{Field: "text", Code: bad}}})
		return
	}
	n, err := s.st.addNote(r.Context(), text, who(r), s.now())
	if err != nil {
		s.apiFail(w, "add note", err)
		return
	}
	api.JSON(w, http.StatusCreated, struct {
		Version string  `json:"version"`
		Note    apiNote `json:"note"`
	}{version, apiNoteOf(n)})
}

// DELETE /api/v1/notes/{id}: needs notes:write.
func (s *server) apiNoteDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, "id is a positive number")
		return
	}
	if err := s.st.deleteNote(r.Context(), id); errors.Is(err, errNotFound) {
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such note")
		return
	} else if err != nil {
		s.apiFail(w, "delete note", err)
		return
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		Deleted int64  `json:"deleted"`
	}{version, id})
}

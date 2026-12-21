package main

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gitlab.gutocarvalho.net/open/gcn/goweb/jobs"
)

// The example resource, notes: viewers read them, editors add and delete them (forms with
// CSRF); the API does the same with tokens (api.go). Replace it with the app's own.

const pageNotes = 100 // notes on the page; the API pages through all of them

// checkNote trims a note and says what is wrong with it: "" when fine, else "empty" or
// "too_long" (the API's field codes, the page's text keys).
func checkNote(body string, max int) (string, string) {
	body = strings.TrimSpace(body)
	switch {
	case body == "":
		return body, "empty"
	case utf8.RuneCountInString(body) > max:
		return body, "too_long"
	}
	return body, ""
}

type notesData struct {
	Notes []note
	Total int
	Max   int
	Error string // a text key
	Body  string // what was typed, shown again after an error
}

func (s *server) handleNotes(w http.ResponseWriter, r *http.Request) {
	s.renderNotes(w, r, http.StatusOK, notesData{})
}

func (s *server) renderNotes(w http.ResponseWriter, r *http.Request, status int, d notesData) {
	p := s.newPage(w, r)
	p.Nav = "notes"
	ns, total, err := s.st.notes(r.Context(), pageNotes, 0)
	if err != nil {
		s.fail(w, r, "notes", err)
		return
	}
	d.Notes, d.Total, d.Max = ns, total, s.settings().maxLength
	p.Data = d
	s.render(w, status, "notes.html", p)
}

func (s *server) handleNoteCreate(w http.ResponseWriter, r *http.Request) {
	u, _ := s.auth.User(r)
	body, bad := checkNote(r.PostFormValue("body"), s.settings().maxLength)
	if bad != "" {
		s.renderNotes(w, r, http.StatusUnprocessableEntity, notesData{Error: "note_" + bad, Body: body})
		return
	}
	if _, err := s.st.addNote(r.Context(), body, u.Key(), s.now()); err != nil {
		s.fail(w, r, "add note", err)
		return
	}
	http.Redirect(w, r, "/notes", http.StatusSeeOther)
}

func (s *server) handleNoteDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound)
		return
	}
	if err := s.st.deleteNote(r.Context(), id); errors.Is(err, errNotFound) {
		s.renderError(w, r, http.StatusNotFound)
		return
	} else if err != nil {
		s.fail(w, r, "delete note", err)
		return
	}
	http.Redirect(w, r, "/notes", http.StatusSeeOther)
}

// The worker's page: its pulse, the schedule (kept in the database by goweb jobs), the last
// jobs and summaries, and "run now" for editors.

type runsData struct {
	WorkerSeen time.Time
	Schedule   string
	Jobs       []jobs.Job
	Summaries  []summary
	Queued     bool // "run now" was pressed and is waiting or running
	Already    bool // it was pressed again while waiting
}

func (s *server) handleRuns(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "runs"
	var d runsData
	var err error
	if d.WorkerSeen, err = s.st.jobs.WorkerLastSeen(); err != nil {
		s.fail(w, r, "worker", err)
		return
	}
	if sc, ok, err := s.st.jobs.Schedule(); err == nil && ok {
		d.Schedule = sc.Describe(jobDaily)
	}
	if d.Jobs, err = s.st.jobs.Jobs(20); err != nil {
		s.fail(w, r, "jobs", err)
		return
	}
	if d.Summaries, err = s.st.summaries(r.Context(), 20); err != nil {
		s.fail(w, r, "summaries", err)
		return
	}
	d.Queued, d.Already = r.URL.Query().Get("queued") == "1", r.URL.Query().Get("queued") == "again"
	p.Data = d
	s.render(w, http.StatusOK, "runs.html", p)
}

// handleRunNow queues the job by hand: one at a time (jobs.ManualKey), run by the worker on
// its next tick.
func (s *server) handleRunNow(w http.ResponseWriter, r *http.Request) {
	u, _ := s.auth.User(r)
	now := s.now()
	err := s.st.jobs.Enqueue(jobSummary, jobs.ManualKey(jobSummary), u.Key(), now, now)
	switch {
	case errors.Is(err, jobs.ErrQueued):
		http.Redirect(w, r, "/runs?queued=again", http.StatusSeeOther)
	case err != nil:
		s.fail(w, r, "run now", err)
	default:
		http.Redirect(w, r, "/runs?queued=1", http.StatusSeeOther)
	}
}

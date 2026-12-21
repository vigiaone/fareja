package main

import (
	"net/http"
	"strings"
)

const langCookie = "fareja-lang"

// translations holds every text the pages show, in pt and en. A key missing in one
// language fails TestTextsInBothLanguages.
var translations = map[string]map[string]string{
	"pt": {
		"title":           "fareja",
		"lede":            "Ponto de partida dos nossos apps em Go. Troque este texto pelo que o app faz.",
		"notes":           "Novidades",
		"notes_lede":      "O que mudou em cada versão.",
		"home":            "Início",
		"source":          "código",
		"kicker":          "bolha.io · fareja",
		"hero_a":          "Ponto de partida dos",
		"hero_b":          "nossos apps",
		"part_of":         "parte da",
		"part_of_gcn":     "parte do",
		"error_title":     "Algo deu errado",
		"error_404":       "Página não encontrada.",
		"error_500":       "Erro interno. Tente de novo em instantes.",
		"error_other":     "Não foi possível atender o pedido.",
		"error_auth":      "Não foi possível entrar. Tente de novo; se continuar, fale com quem administra o app.",
		"login":           "Entrar",
		"logout":          "Sair",
		"account":         "Sua conta",
		"users":           "Contas",
		"nav_notes":       "Notas",
		"nav_runs":        "Rodadas",
		"notes_title":     "Notas",
		"notes_page_lede": "O recurso de exemplo: quem lê vê as notas, quem edita cria e apaga. A API faz o mesmo com tokens.",
		"notes_empty":     "Nenhuma nota ainda.",
		"note_new":        "Nova nota",
		"note_add":        "Adicionar",
		"note_delete":     "Apagar",
		"note_empty":      "Escreva alguma coisa.",
		"note_too_long":   "Nota longa demais.",
		"col_note":        "Nota",
		"col_by":          "Por",
		"col_when":        "Quando",
		"col_job":         "Tarefa",
		"col_state":       "Estado",
		"col_result":      "Resultado",
		"runs_title":      "Rodadas",
		"runs_lede":       "O worker roda a tarefa de exemplo pela agenda guardada no banco; quem edita pode rodar agora.",
		"worker_seen":     "Worker visto",
		"schedule":        "Agenda",
		"schedule_none":   "o worker ainda não rodou",
		"run_now":         "Rodar agora",
		"run_queued":      "Na fila: o worker roda em até 30 segundos.",
		"run_already":     "Já estava na fila.",
		"jobs_title":      "Tarefas",
		"jobs_empty":      "Nada ainda.",
		"summaries_title": "Resumos",
		"legend_waiting":  "esperando o worker ou rodando",
		"legend_done":     "terminou bem",
		"legend_failed":   "falhou; o motivo está no log do worker",
		"api_lede":        "As notas em JSON, para scripts e agentes. Ler pede um token; escrever, um token com o escopo notes:write.",
		"api_scope_read":  "lê as notas e a saúde do app",
		"api_scope_notes": "cria e apaga notas (só pela linha de comando: fareja token add ... --scope notes:write)",
		"api_ex_list":     "As últimas notas",
		"api_ex_add":      "Criar uma nota (token com notes:write)",
		"api_from_vault":  "do cofre",
	},
	"en": {
		"title":           "fareja",
		"lede":            "Starting point of our Go apps. Replace this text with what the app does.",
		"notes":           "Release notes",
		"notes_lede":      "What changed in each version.",
		"home":            "Home",
		"source":          "source code",
		"kicker":          "bolha.io · fareja",
		"hero_a":          "Starting point of",
		"hero_b":          "our apps",
		"part_of":         "part of",
		"part_of_gcn":     "part of",
		"error_title":     "Something went wrong",
		"error_404":       "Page not found.",
		"error_500":       "Internal error. Try again in a moment.",
		"error_other":     "The request could not be served.",
		"error_auth":      "Signing in did not work. Try again; if it keeps failing, ask whoever runs the app.",
		"login":           "Sign in",
		"logout":          "Sign out",
		"account":         "Your account",
		"users":           "Accounts",
		"nav_notes":       "Notes",
		"nav_runs":        "Runs",
		"notes_title":     "Notes",
		"notes_page_lede": "The example resource: viewers see the notes, editors add and delete them. The API does the same with tokens.",
		"notes_empty":     "No notes yet.",
		"note_new":        "New note",
		"note_add":        "Add",
		"note_delete":     "Delete",
		"note_empty":      "Write something.",
		"note_too_long":   "The note is too long.",
		"col_note":        "Note",
		"col_by":          "By",
		"col_when":        "When",
		"col_job":         "Job",
		"col_state":       "State",
		"col_result":      "Result",
		"runs_title":      "Runs",
		"runs_lede":       "The worker runs the example job on the schedule kept in the database; editors can run it now.",
		"worker_seen":     "Worker seen",
		"schedule":        "Schedule",
		"schedule_none":   "the worker has not run yet",
		"run_now":         "Run now",
		"run_queued":      "Queued: the worker runs it within 30 seconds.",
		"run_already":     "It was already queued.",
		"jobs_title":      "Jobs",
		"jobs_empty":      "Nothing yet.",
		"summaries_title": "Summaries",
		"legend_waiting":  "waiting for the worker, or running",
		"legend_done":     "finished well",
		"legend_failed":   "failed; the reason is in the worker's log",
		"api_lede":        "The notes as JSON, for scripts and agents. Reading takes a token; writing, a token with the notes:write scope.",
		"api_scope_read":  "reads the notes and the app's health",
		"api_scope_notes": "adds and deletes notes (command line only: fareja token add ... --scope notes:write)",
		"api_ex_list":     "The latest notes",
		"api_ex_add":      "Add a note (a token with notes:write)",
		"api_from_vault":  "from the vault",
	},
}

// language picks pt or en: ?lang= (remembered in a cookie), then the cookie, then
// the browser's Accept-Language, then the file's lang (live).
func (s *server) language(w http.ResponseWriter, r *http.Request) string {
	if l := r.URL.Query().Get("lang"); translations[l] != nil {
		http.SetCookie(w, &http.Cookie{Name: langCookie, Value: l, Path: "/", MaxAge: 365 * 24 * 3600,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}) // served over HTTPS behind the proxy
		return l
	}
	if c, err := r.Cookie(langCookie); err == nil && translations[c.Value] != nil {
		return c.Value
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		if base := strings.SplitN(tag, "-", 2)[0]; translations[base] != nil {
			return base
		}
	}
	return s.settings().lang
}

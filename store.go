package main

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/base/goweb/pgkit"
	"gitlab.gutocarvalho.net/open/base/goweb/sqlitekit"
)

// The data lives in PostgreSQL or in one SQLite file (goweb decision 0010): FAREJA_DB is a
// postgres:// DSN or a file path. The SQL is written once with "?" placeholders, rebound for
// PostgreSQL (dbkit.Rebind). Times are UTC text (dbkit.TimeLayout) on both, TIMESTAMPTZ columns
// on PostgreSQL, read back with dbkit.ParseTime. Flags are 0/1 integers on both.
//
// What is kept, per forge (its name in the file):
//   - rounds: one row per round, with its counts;
//   - findings: everything ever found, never deleted. A finding is open, ignored (someone said
//     it is fine) or gone (its source was checked again and it was not there); found again, it
//     opens again. baseline marks what was already there when fareja first looked, so only what
//     appears later is news;
//   - repos: every repository seen, when its content was last read and what has ever been
//     checked on it in full;
//   - accounts: the accounts seen (new since the last round, or waiting for approval);
//   - usage: the shared runner's use by repository, per round;
//   - exceptions: what is expected and not worth a look (one finding, or a repository prefix
//     and a kind).

// sqliteSchema is the app's tables on SQLite. Every statement runs at each open (sqlitekit
// keeps no record of steps), so each must be safe to run again: CREATE ... IF NOT EXISTS,
// DROP ... IF EXISTS. A column added later goes in a sqlitekit.AddColumns list; never edit a
// released statement.
var sqliteSchema = []string{
	`CREATE TABLE IF NOT EXISTS rounds (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		forge        TEXT NOT NULL,
		started_at   TEXT NOT NULL,
		finished_at  TEXT NOT NULL,
		created_by   TEXT NOT NULL,
		state        TEXT NOT NULL,
		seed         INTEGER NOT NULL DEFAULT 0,
		repos        INTEGER NOT NULL DEFAULT 0,
		read         INTEGER NOT NULL DEFAULT 0,
		failed       INTEGER NOT NULL DEFAULT 0,
		too_big      INTEGER NOT NULL DEFAULT 0,
		partial      INTEGER NOT NULL DEFAULT 0,
		findings     INTEGER NOT NULL DEFAULT 0,
		new_findings INTEGER NOT NULL DEFAULT 0,
		gone         INTEGER NOT NULL DEFAULT 0,
		accounts     INTEGER NOT NULL DEFAULT 0,
		new_repos    INTEGER NOT NULL DEFAULT 0,
		problems     INTEGER NOT NULL DEFAULT 0,
		error        TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS rounds_forge ON rounds (forge, id)`,
	`CREATE TABLE IF NOT EXISTS findings (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		forge       TEXT NOT NULL,
		key         TEXT NOT NULL,
		kind        TEXT NOT NULL,
		repo        TEXT NOT NULL,
		detail      TEXT NOT NULL,
		first_round INTEGER NOT NULL,
		first_seen  TEXT NOT NULL,
		last_seen   TEXT NOT NULL,
		gone_at     TEXT,
		baseline    INTEGER NOT NULL DEFAULT 0,
		ignored_at  TEXT,
		ignored_by  TEXT NOT NULL DEFAULT '',
		UNIQUE (forge, key)
	)`,
	`CREATE INDEX IF NOT EXISTS findings_repo ON findings (forge, repo)`,
	`CREATE TABLE IF NOT EXISTS repos (
		forge         TEXT NOT NULL,
		path          TEXT NOT NULL,
		first_round   INTEGER NOT NULL,
		first_seen    TEXT NOT NULL,
		last_seen     TEXT NOT NULL,
		gone_at       TEXT,
		created       TEXT,
		visibility    TEXT NOT NULL DEFAULT '',
		import_url    TEXT NOT NULL DEFAULT '',
		size_kb       INTEGER NOT NULL DEFAULT 0,
		last_activity TEXT,
		content       TEXT NOT NULL DEFAULT '',
		read_at       TEXT,
		checked       INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (forge, path)
	)`,
	`CREATE TABLE IF NOT EXISTS accounts (
		forge       TEXT NOT NULL,
		name        TEXT NOT NULL,
		domain      TEXT NOT NULL DEFAULT '',
		state       TEXT NOT NULL DEFAULT '',
		pending     INTEGER NOT NULL DEFAULT 0,
		admin       INTEGER NOT NULL DEFAULT 0,
		created     TEXT,
		first_round INTEGER NOT NULL,
		first_seen  TEXT NOT NULL,
		last_seen   TEXT NOT NULL,
		PRIMARY KEY (forge, name)
	)`,
	`CREATE TABLE IF NOT EXISTS usage (
		round_id INTEGER NOT NULL,
		forge    TEXT NOT NULL,
		repo     TEXT NOT NULL,
		runs     INTEGER NOT NULL,
		minutes  INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS usage_round ON usage (round_id)`,
	`CREATE TABLE IF NOT EXISTS exceptions (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		forge       TEXT NOT NULL DEFAULT '',
		repo        TEXT NOT NULL DEFAULT '',
		kind        TEXT NOT NULL DEFAULT '',
		finding_key TEXT NOT NULL DEFAULT '',
		reason      TEXT NOT NULL,
		created_by  TEXT NOT NULL,
		created_at  TEXT NOT NULL
	)`,
	// 0.1.0's example tables (the template's notes), unused since 0.2.0. These run at every
	// open: the names notes and summaries can never be used again for a table.
	`DROP TABLE IF EXISTS notes`,
	`DROP TABLE IF EXISTS summaries`,
}

// pgMigrations is the same on PostgreSQL. Released migrations are never edited or reordered:
// a change is a new step appended here (TestReleasedMigrations pins the released ones).
//
// app-1 is 0.1.0's, as released: the template's example tables. app-2 (0.2.1) is the scanner's
// tables. 0.2.0 shipped them as an edited app-1, so a database made by 0.2.0 already has them
// with app-1 recorded, and one made by 0.1.0 has app-1 recorded without them: app-2 is written
// with IF NOT EXISTS so it is right for both, and drops the example tables nothing reads.
var pgMigrations = []pgkit.Migration{{Name: "app-1", SQL: `
CREATE TABLE notes (
  id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  body       TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE summaries (
  id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  at         TIMESTAMPTZ NOT NULL,
  notes      INTEGER NOT NULL,
  created_by TEXT NOT NULL
);
`}, {Name: "app-2", SQL: `
CREATE TABLE IF NOT EXISTS rounds (
  id           BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  forge        TEXT NOT NULL,
  started_at   TIMESTAMPTZ NOT NULL,
  finished_at  TIMESTAMPTZ NOT NULL,
  created_by   TEXT NOT NULL,
  state        TEXT NOT NULL,
  seed         INTEGER NOT NULL DEFAULT 0,
  repos        INTEGER NOT NULL DEFAULT 0,
  read         INTEGER NOT NULL DEFAULT 0,
  failed       INTEGER NOT NULL DEFAULT 0,
  too_big      INTEGER NOT NULL DEFAULT 0,
  partial      INTEGER NOT NULL DEFAULT 0,
  findings     INTEGER NOT NULL DEFAULT 0,
  new_findings INTEGER NOT NULL DEFAULT 0,
  gone         INTEGER NOT NULL DEFAULT 0,
  accounts     INTEGER NOT NULL DEFAULT 0,
  new_repos    INTEGER NOT NULL DEFAULT 0,
  problems     INTEGER NOT NULL DEFAULT 0,
  error        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS rounds_forge ON rounds (forge, id);
CREATE TABLE IF NOT EXISTS findings (
  id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  forge       TEXT NOT NULL,
  key         TEXT NOT NULL,
  kind        TEXT NOT NULL,
  repo        TEXT NOT NULL,
  detail      TEXT NOT NULL,
  first_round BIGINT NOT NULL,
  first_seen  TIMESTAMPTZ NOT NULL,
  last_seen   TIMESTAMPTZ NOT NULL,
  gone_at     TIMESTAMPTZ,
  baseline    INTEGER NOT NULL DEFAULT 0,
  ignored_at  TIMESTAMPTZ,
  ignored_by  TEXT NOT NULL DEFAULT '',
  UNIQUE (forge, key)
);
CREATE INDEX IF NOT EXISTS findings_repo ON findings (forge, repo);
CREATE TABLE IF NOT EXISTS repos (
  forge         TEXT NOT NULL,
  path          TEXT NOT NULL,
  first_round   BIGINT NOT NULL,
  first_seen    TIMESTAMPTZ NOT NULL,
  last_seen     TIMESTAMPTZ NOT NULL,
  gone_at       TIMESTAMPTZ,
  created       TIMESTAMPTZ,
  visibility    TEXT NOT NULL DEFAULT '',
  import_url    TEXT NOT NULL DEFAULT '',
  size_kb       BIGINT NOT NULL DEFAULT 0,
  last_activity TIMESTAMPTZ,
  content       TEXT NOT NULL DEFAULT '',
  read_at       TIMESTAMPTZ,
  checked       INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (forge, path)
);
CREATE TABLE IF NOT EXISTS accounts (
  forge       TEXT NOT NULL,
  name        TEXT NOT NULL,
  domain      TEXT NOT NULL DEFAULT '',
  state       TEXT NOT NULL DEFAULT '',
  pending     INTEGER NOT NULL DEFAULT 0,
  admin       INTEGER NOT NULL DEFAULT 0,
  created     TIMESTAMPTZ,
  first_round BIGINT NOT NULL,
  first_seen  TIMESTAMPTZ NOT NULL,
  last_seen   TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (forge, name)
);
CREATE TABLE IF NOT EXISTS usage (
  round_id BIGINT NOT NULL,
  forge    TEXT NOT NULL,
  repo     TEXT NOT NULL,
  runs     INTEGER NOT NULL,
  minutes  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS usage_round ON usage (round_id);
CREATE TABLE IF NOT EXISTS exceptions (
  id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  forge       TEXT NOT NULL DEFAULT '',
  repo        TEXT NOT NULL DEFAULT '',
  kind        TEXT NOT NULL DEFAULT '',
  finding_key TEXT NOT NULL DEFAULT '',
  reason      TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL
);
DROP TABLE IF EXISTS notes;
DROP TABLE IF EXISTS summaries;
`}}

// optionalSQLite and optionalPG are the tables of optional parts (report.go adds its queue).
var (
	optionalSQLite []string
	optionalPG     []pgkit.Migration
)

func isDSN(target string) bool {
	return strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://")
}

type store struct {
	db   *sql.DB
	jobs *jobs.Store // the worker's schedule and queue (goweb jobs)
	// set by an optional part (report.go) when reporting is on, nil otherwise: queueForge
	// queues a forge's summary after its round, in the round's transaction
	queueForge func(ctx context.Context, tx *sql.Tx, r round) error
}

// openStore opens the database and brings its tables up to date: the app's, then goweb's
// (jobs; confkit's last good config file), then the optional parts'. Only appended to.
func openStore(target string) (*store, error) {
	var (
		db  *sql.DB
		err error
	)
	if isDSN(target) {
		m := slices.Concat(pgMigrations, jobs.PostgresMigrations, confkit.PostgresMigrations, optionalPG)
		db, err = pgkit.Open(target, pgkit.Options{}, m...)
	} else {
		db, err = sqlitekit.Open(target, false, slices.Concat(sqliteSchema, []string{jobs.Schema, confkit.Schema}, optionalSQLite)...)
	}
	if err != nil {
		return nil, err
	}
	return &store{db: db, jobs: &jobs.Store{DB: db}}, nil
}

func (s *store) Close() error { return s.db.Close() }

func (s *store) q(query string) string { return dbkit.Rebind(s.db, query) }

func dbTime(t time.Time) string { return t.UTC().Format(dbkit.TimeLayout) }

// nullTime is a time for a column that may be NULL: the zero time is NULL.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return dbTime(t)
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

var errNotFound = errors.New("not found")

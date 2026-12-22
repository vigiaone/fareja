package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/forge"
	"gitlab.gutocarvalho.net/open/vigia/fareja/internal/scan"
)

// The worker (`fareja worker`): the same image as the panel, in its own container, with the
// background work (goweb decision 0006). Its schedule lives in the database (goweb jobs): the
// default below is written on the first tick, and "run now" on the rounds page queues a job the
// next tick runs. Nothing is in cron. It reads the config file again between ticks.
//
// The periodic job (and "run now" for every forge) runs no round itself: it queues one job per
// forge in the file, which the same tick then runs one after the other. Each job is one forge,
// held for its own lease, so a long list of forges never outlasts workerLease (goweb jobs does
// not renew a lease: a job past it is taken as dead and run again). A round stopped by a
// shutdown queues itself again, so a deploy in the middle of one does not lose the slot.

const (
	jobRound = "round"   // the periodic job: a round over the forges
	jobDaily = "summary" // the schedule's daily job: off by default; counts what is open

	workerTick   = 30 * time.Second
	workerLease  = 3 * time.Hour    // a job longer than this is taken as dead and run again
	forgeTimeout = 2 * time.Hour    // one forge's round, one job: kept well inside workerLease
	readMargin   = time.Hour        // activity this much older than the last read still counts as new
	repoTimeout  = 10 * time.Minute // reading one repository's archive
)

type worker struct {
	st     *store
	rl     *confkit.Reloader[fileConfig] // nil without a file
	cfg    fileConfig                    // the file as the worker started
	now    func() time.Time
	logw   io.Writer
	getenv func(string) string // the tokens; os.Getenv
	// open builds a forge's reader (tests put a fake here); nil: forgeConfig.client
	open func(forgeConfig) (forge.Forge, error)
}

// runWorker is `fareja worker [--once]`.
func runWorker(args []string, errw io.Writer) int {
	fs := flag.NewFlagSet(appName+" worker", flag.ContinueOnError)
	fs.SetOutput(errw)
	once := fs.Bool("once", false, "one tick and exit (debugging)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	e, err := loadEnv()
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	if e.authDB != "" { // the worker talks to the outside: it must not be able to write an account
		fmt.Fprintf(errw, "%s_AUTH_DB is the panel's: remove it from the worker's environment\n", envPrefix)
		return 2
	}
	st, err := openStore(e.db)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer st.Close()
	rl, cfg, err := openConfig(e.config, confkit.DBLastGood{DB: st.db})
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	w := &worker{st: st, rl: rl, cfg: cfg, now: time.Now, logw: errw, getenv: os.Getenv}
	if *once {
		if w.runner().TickOnce(context.Background()) {
			return 0
		}
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, start := range workerStarts { // optional parts (report.go)
		if err := start(ctx, w, e.listen); err != nil {
			fmt.Fprintln(errw, err)
			return 2
		}
	}
	log.Printf("%s %s worker started", appName, version)
	w.runner().Run(ctx)
	return 0
}

// runner is goweb's jobs loop with this app's jobs.
func (w *worker) runner() *jobs.Runner {
	return &jobs.Runner{
		Store:    w.st.jobs,
		Periodic: jobRound,
		Daily:    jobDaily,
		Default:  jobs.Schedule{EveryHours: 24, Minute: 0, TZ: w.cfg.TimeZone}, // once a day, at midnight
		LastRun: func() (time.Time, error) {
			return w.st.lastRound(context.Background())
		},
		BeforeTick: func(time.Time) { w.reload() },
		Handlers:   map[string]jobs.Handler{jobRound: w.round, jobDaily: w.summary},
		Now:        w.now,
		Tick:       workerTick,
		Lease:      workerLease,
	}
}

// config is the file in force now: a changed forges: list counts from the next job.
func (w *worker) config() fileConfig {
	if w.rl == nil {
		return w.cfg
	}
	c, _ := w.rl.Current()
	return c
}

// reload takes a changed config file between jobs; a broken one is refused and the one in
// force stays (logged once per bad file).
func (w *worker) reload() {
	if w.rl == nil {
		return
	}
	_, before := w.rl.Current()
	changed, err := w.rl.Check()
	if err != nil {
		if before.Err == nil || before.Err.Error() != err.Error() {
			log.Printf("config: %s refused, keeping the one in force: %v", before.Path, err)
		}
		return
	}
	if changed {
		next, _ := w.rl.Current()
		if wait := restartOnly(w.cfg, next); len(wait) > 0 {
			log.Printf("config: %s changed; it takes effect on restart", strings.Join(wait, ", "))
		}
	}
}

// round is the periodic job. Without a payload it queues one job per forge in the file and
// returns; with one (a forge's name) it runs that forge's round. The result has counts only:
// what was found is on the pages, and the forges' own words (which may carry names) go to the
// log.
func (w *worker) round(ctx context.Context, j *jobs.Job, _ jobs.Schedule) (string, bool) {
	forges := w.config().Forges
	if j.Payload == "" {
		return w.fanOut(j, forges)
	}
	i := slices.IndexFunc(forges, func(f forgeConfig) bool { return f.Name == j.Payload })
	if i < 0 {
		return "no forge named " + j.Payload + " in the config file", false
	}
	r, err := w.roundOne(ctx, forges[i], j.CreatedBy)
	if err != nil {
		log.Printf("round %s: %v", forges[i].Name, err)
		return forges[i].Name + ": database error (see the worker's log)", false
	}
	line, ok := r.describe(), r.State == roundComplete
	if ctx.Err() != nil { // stopped by a shutdown: queue it again for the next start
		now := w.now()
		key := fmt.Sprintf("%s@resume-%d", jobRound, j.ID)
		if err := w.st.jobs.EnqueueWith(jobRound, key, j.Payload, "resume", now, now); err != nil && !errors.Is(err, jobs.ErrQueued) {
			log.Printf("round: queue the resume: %v", err)
		}
		line += "\nstopped by a shutdown; queued again"
		ok = false
	}
	return line, ok
}

// fanOut queues a job for each forge. A scheduled parent keys them on itself, so a parent run
// twice (its worker died) does not queue them twice. "Run now" for every forge (a manual
// parent) uses the same keys as "run now" for one forge, freed when each forge's job ends: a
// second press, or the one-forge button, does not queue a forge whose round is still waiting or
// running. The person or slot that asked is kept on each.
func (w *worker) fanOut(j *jobs.Job, forges []forgeConfig) (string, bool) {
	if len(forges) == 0 {
		return "no forges in the config file", true
	}
	now := w.now()
	manual := strings.HasSuffix(j.UniqueKey, "@manual")
	var queued, already []string
	for _, fc := range forges {
		key := fmt.Sprintf("%s@%d:%s", jobRound, j.ID, fc.Name)
		if manual {
			key = jobs.ManualKey(jobRound + ":" + fc.Name)
		}
		err := w.st.jobs.EnqueueWith(jobRound, key, fc.Name, j.CreatedBy, now, now)
		switch {
		case errors.Is(err, jobs.ErrQueued):
			already = append(already, fc.Name)
		case err != nil:
			log.Printf("round: queue %s: %v", fc.Name, err)
			return "database error (see the worker's log)", false
		default:
			queued = append(queued, fc.Name)
		}
	}
	var lines []string
	if len(queued) > 0 {
		lines = append(lines, "queued a round for "+strings.Join(queued, ", "))
	}
	if len(already) > 0 {
		lines = append(lines, "already queued: "+strings.Join(already, ", "))
	}
	return strings.Join(lines, "\n"), true
}

// roundOne runs one forge's round and stores it. A forge that cannot be listed is a failed
// round (stored, generic reason); only a database error is returned.
func (w *worker) roundOne(ctx context.Context, fc forgeConfig, by string) (round, error) {
	started := w.now()
	open := w.open
	if open == nil {
		open = func(fc forgeConfig) (forge.Forge, error) { return fc.client(w.getenv) }
	}
	f, err := open(fc)
	if err != nil {
		log.Printf("round %s: %v", fc.Name, err)
		return w.st.saveFailedRound(ctx, fc.Name, by, started, w.now(), roundErrNoToken)
	}
	rs, err := w.st.roundStart(ctx, fc.Name)
	if err != nil {
		return round{}, err
	}
	o := scan.Options{Since: rs.Since, Read: rs.Read, Margin: readMargin, RepoTimeout: repoTimeout,
		Trusted: fc.Trusted, HeavyMinutes: fc.heavy(), MaxRepoKB: fc.maxRepoKB(), Now: w.now}
	rctx, cancel := context.WithTimeout(ctx, forgeTimeout)
	res, err := scan.Round(rctx, f, o)
	cancel()
	for _, p := range limitLines(resProblems(res), 50) {
		log.Printf("round %s: %s", fc.Name, scan.Clean(p)) // names from the forge: one line each
	}
	// the round's own work is done: store it even if the shutdown came meanwhile
	sctx := context.WithoutCancel(ctx)
	if res == nil {
		log.Printf("round %s: %v", fc.Name, err)
		return w.st.saveFailedRound(sctx, fc.Name, by, started, w.now(), roundErrListFailed)
	}
	return w.st.saveRound(sctx, fc.Name, by, started, w.now(), res)
}

func resProblems(res *scan.Result) []string {
	if res == nil {
		return nil
	}
	return res.Problems
}

// limitLines keeps the first n lines and says how many more there were.
func limitLines(ls []string, n int) []string {
	if len(ls) <= n {
		return ls
	}
	return append(slices.Clone(ls[:n]), fmt.Sprintf("... and %d more", len(ls)-n))
}

// summary is the daily job (off unless the schedule turns it on): what is open, by forge.
func (w *worker) summary(ctx context.Context, _ *jobs.Job, _ jobs.Schedule) (string, bool) {
	cs, err := w.st.counts(ctx, w.now())
	if err != nil {
		log.Printf("summary: %v", err)
		return "database error (see the worker's log)", false // never the error's text on the page
	}
	var lines []string
	for _, fc := range w.config().Forges {
		c := cs[fc.Name]
		if c == nil {
			c = &forgeCount{}
		}
		lines = append(lines, fmt.Sprintf("%s: %d open (%d serious, %d new), %d accounts waiting", fc.Name, c.Open, c.Serious, c.New, c.Pending))
	}
	return strings.Join(lines, "\n"), true
}

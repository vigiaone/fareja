package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/goweb/confkit"
	"gitlab.gutocarvalho.net/open/gcn/goweb/jobs"
)

// The worker (`fareja worker`): the same image as the panel, in its own container, with the
// background work (goweb decision 0006). Its schedule lives in the database (goweb jobs): the
// default below is written on the first tick, and "run now" on the runs page queues a job the
// next tick runs. Nothing is in cron. It reads the config file again between ticks.
//
// The example job counts the notes and records a summary row. Replace it with the app's work;
// keep each job well inside workerLease.

const (
	jobSummary = "summary" // the periodic job (the schedule's every_hours/minute)
	jobDaily   = "daily"   // the schedule's daily job: off by default, runs the same code

	workerTick  = 30 * time.Second
	workerLease = 10 * time.Minute // a job longer than this is taken as dead and run again
)

type worker struct {
	st   *store
	rl   *confkit.Reloader[fileConfig] // nil without a file
	cfg  fileConfig
	now  func() time.Time
	logw io.Writer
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
	w := &worker{st: st, rl: rl, cfg: cfg, now: time.Now, logw: errw}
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
		Periodic: jobSummary,
		Daily:    jobDaily,
		Default:  jobs.Schedule{EveryHours: 24, Minute: 0, TZ: w.cfg.TimeZone}, // once a day, at midnight
		LastRun: func() (time.Time, error) {
			return w.st.lastSummary(context.Background())
		},
		BeforeTick: func(time.Time) { w.reload() },
		Handlers:   map[string]jobs.Handler{jobSummary: w.summary, jobDaily: w.summary},
		Now:        w.now,
		Tick:       workerTick,
		Lease:      workerLease,
	}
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

// summary is the example job: it counts the notes and records a run row.
func (w *worker) summary(ctx context.Context, j *jobs.Job, _ jobs.Schedule) (string, bool) {
	_, n, err := w.st.notes(ctx, 1, 0)
	if err == nil {
		err = w.st.addSummary(ctx, summary{At: w.now(), Notes: n, By: j.CreatedBy})
	}
	if err != nil {
		log.Printf("summary: %v", err)
		return "database error (see the worker's log)", false // never the error's text on the page
	}
	return fmt.Sprintf("%d notes", n), true
}

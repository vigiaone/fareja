# Changelog

All notable changes to fareja. Versions follow [SemVer](https://semver.org/); images are
published as `registry.gutocarvalho.net/images/fareja:<version>-<build>`.

## 0.11.1 — 2026-12-31

### Changed
- "Report a problem" is quieter: a line of text with two links above the footer, no longer a box, and a plain button at
  the top. ui 0.9.0.

## 0.11.0 — 2026-12-30

### Added
- "Report a problem" in the header, and a block above the footer to report a problem or ask for a feature on
  [Relata](https://relata.gutocarvalho.net), where an e-mail address is enough. The sign-in page has them too.
  They are links with the app's name and version, and nothing is sent until a click. `feedback.show: false` takes them
  off and `feedback.url` names another Relata.

### Changed
- The line of sections looks as in the central panel and stays in sight while the page scrolls. "Report a problem" is at its end.
- goweb 0.56.0 and the family's ui 0.8.0.

## 0.10.2 — 2026-12-27

### Changed
- The label above the title of the API page reads "vigia · fareja", as on the other pages.

## 0.10.1 — 2026-12-27

### Changed
- The running version sits under the name at the top, aligned to its right end (open/base/ui 0.6.2).

## 0.10.0 — 2026-12-27

### Added
- The running version beside the name at the top of every page, and in the footer where fareja runs
  (Kubernetes, Docker, Podman or directly on the machine).
- Administrators see a notice at the top when a new version is out. The panel looks it up once a day
  in the public repository and registry, and sends nothing about the installation;
  `updates.check: false` turns it off (goweb 0.41, its decision 0022).

## 0.9.0 — 2026-12-27

### Added
- With `vigia_central`, each report says where fareja runs (Kubernetes, Docker, Podman or directly on
  the machine), which it finds out by itself (goweb 0.40).

### Changed
- The README says it: fareja is made and tested for containers, and running the binary directly on a
  machine is not recommended.

## 0.8.1 — 2026-12-25

### Added
- The summary and the front page says what the module uses to do its work, with links: the GitLab
  and Forgejo APIs.

## 0.8.0 — 2026-12-22

### Added
- The panel can run more than one replica: with `FAREJA_AUTH_DB` the accounts, API tokens, ended
  sessions and failed sign-ins are in a database instead of files in `/data`. What the files hold
  is taken in at the first start. Without the variable nothing changes.

## 0.7.0 — 2026-12-22

### Added
- `/livez` and `/readyz`, for Kubernetes: the first says the process answers, the second that it
  can take requests (its database answers and it is not stopping). `/healthz` stays as it was.

### Fixed
- Stopping or updating the app no longer cuts the requests it was still answering.

## 0.6.2 — 2026-12-22

- The numbers in the summary are underlined only under the mouse; they are still links.

## 0.6.1 — 2026-12-22

- The coloured labels in the summary (findings by kind) are no longer underlined; they are still
  links.

## 0.6.0 — 2026-12-22

### Added
- **`/metrics` for Prometheus**, on a port of its own: `metrics.listen` in `fareja.yaml` (e.g. `":9090"`), off
  when left out. It has the requests by route and the checks of `/api/v1/health`
  (`app_health_status`: 0 ok, 1 degraded, 2 down). It asks for no token, so publish it on
  127.0.0.1 only; the app's own port never has it. The worker opens none.

### Changed
- The server and the worker log one JSON object per line (`time`, `level`, `msg`, `app`, `version`) when the
  output is not a terminal; a panic and a failed start are level ERROR. The commands keep plain text.
- goweb 0.32.1 (its decision 0018), Go 1.27.

## 0.5.1 — 2026-12-22

- The menu is easier to read: the sections have a line of their own, with the current one
  marked, and API, release notes, language and account stay in the header. Its words no longer
  break in the middle.

## 0.5.0 — 2026-12-22

- fareja can report to vigia: with `vigia_central` in the config file, the worker sends after
  each forge's round a summary of that forge (the round's state, repositories read, open
  findings by kind, accounts waiting for approval). Counts only: no repository, account or
  finding leaves the installation (decision 0007). The token goes in `worker.env`.
- A failed round is stored in one transaction, like the others.

## 0.4.0 — 2026-12-22

- The API reads everything the panel lists: `GET /api/v1/accounts`, `/repos` (new ones, or
  with `list=unread` the ones not read in full), `/runner` and `/exceptions`, each with
  `forge`, `limit` and `offset` like the other lists.
- The compose install follows the family's names: the panel's secrets in `panel.env`, the
  worker's (the forges' tokens) in `worker.env`, the settings folder mounted at `/config`.

### Upgrading

- With docker compose: rename `fareja.env` to `panel.env`, move `FAREJA_GITLAB_TOKEN` and
  `FAREJA_FORGEJO_TOKEN` from `.env` to a new `worker.env`, then `docker compose up -d`.

## 0.3.0 — 2026-12-21

- Settings come only from `fareja.yaml`. A variable that holds a setting (for example
  `FAREJA_BASE_URL` or `FAREJA_TOTP_LEVEL`) now stops the start with a message naming the
  variable and the key to use instead; before, it was ignored without a word. A `*_env` key must
  name a variable of its own.
- Built on goweb 0.29.0.

## 0.2.5 — 2026-12-21

- A finding that goes away and later comes back counts as new, even if it was there on the
  first look.

## 0.2.4 — 2026-12-21

- An attachment or a package that is renamed is a new finding: what was marked as fine was the
  old name.
- A finding marked as fine that goes away and later comes back opens again.

## 0.2.3 — 2026-12-21

- A repository that keeps using the shared runner over the limit is one finding, not a new one
  every day; it shows the minutes of the last round.
- An attachment or a package is the same finding when resized: it is known by the forge's id,
  which no longer shows in its text (0.2.4: and its name).
- A finding found again shows the newest detail.
- Because of the two changes above, attachments, packages and heavy use already stored look new
  once after the upgrade (fareja is not in use anywhere yet).

## 0.2.2 — 2026-12-21

- Every change made on the panel, the API or the command line goes to the log as one `audit:`
  line saying who did it: ignoring or reopening a finding, adding or deleting an exception, and
  "run now". The database keeps only the current state (a reopened finding forgets who ignored
  it, a deleted exception leaves nothing), so the log is the trail.
- What a round could not read is logged with control characters removed, so a name from a
  forge cannot split it into lines that look like the app's own.

## 0.2.1 — 2026-12-21

- Upgrading from 0.1.0 on PostgreSQL now works: 0.2.0 changed a database step that 0.1.0 had
  already run, so such a database never got the tables for rounds and findings. The step is back
  as 0.1.0 shipped it, and a new one creates those tables (a database made by 0.2.0 already has
  them and is left as is). The template's example tables (notes) are removed, on SQLite too.
- A scheduled round over several forges is now one job per forge on the rounds page. Before, a
  slow round over two forges could outlast the worker's hold on the job and be started again
  while it was still running.
- Why a round failed (no token, the forge could not be listed) is shown in Portuguese or
  English, as the page is. In the API, a failed round's `error` is now a code (`no_token`,
  `list_failed`) instead of an English sentence.
- Built on goweb 0.28.0 (moved to open/base/goweb).

## 0.2.0 — 2026-12-21

- Rounds on a schedule: the worker looks at every forge in the config file's new `forges:`
  list, once a day by default; editors run one forge, or all, from the rounds page.
- What a round finds is kept with its history: open, ignored, excepted or gone. A finding goes
  away only when its source was checked again in full; a round stopped midway, a source that
  failed or a repository too big to download never hides one.
- The first look at a forge is its baseline: what was already there is not news.
- New pages: summary, findings (ignore, reopen, make an exception), accounts waiting for
  approval, new repositories and the ones not read in full, the shared runner's use, rounds,
  exceptions.
- API: `GET /api/v1/summary`, `/findings` and `/rounds`; ignore and reopen a finding with the
  `findings:write` scope.
- `fareja exception add|list|delete` on the command line.
- On Forgejo, releases and Actions the repository has turned off are no longer asked for.
- The template's example notes are gone.

## 0.1.0 — 2026-12-21

- First version, from open/gcn/go-app-template 1.0.0.

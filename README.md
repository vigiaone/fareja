# fareja


fareja looks at code forges (GitLab and Forgejo) for what nobody should host on them: malware,
miners, stealers, phishing sites, executables, scheduled CI in someone else's repository and abuse
of the shared runner. It reads each forge through its API with a read-only token, keeps what it
finds with its history, and shows it on a panel and an API. For whoever runs a forge that other
people use.

## Made for agents

> **The goal of fareja is to be used by an agent, through the API.** The web panel is information
> for people. The API is for automation and, above all, for the agent that does the work with you.

1. **The agent reads** the findings (`GET /api/v1/findings`).
2. **It plans:** looks into each one and writes what to do about it.
3. **You approve** the plan, or change it.
4. **It carries out** the approved plan on your machines, with its own access, and checks the
   result.

A first request: *"What turned up since yesterday? Tell me what is real and what to do."*

The setup is ready to use in [open/vigia/agente](https://gitlab.gutocarvalho.net/open/vigia/agente): SSH keys, vault, work rules, a skill
and the [guide](https://gitlab.gutocarvalho.net/open/vigia/agente/-/blob/main/docs/guide.md) ([português](https://gitlab.gutocarvalho.net/open/vigia/agente/-/blob/main/docs/guide.pt.md)).

## Contents

- [Made for agents](#made-for-agents)
- [How it works](#how-it-works)
- [Findings, rounds and exceptions](#findings-rounds-and-exceptions)
- [Container image](#container-image)
- [Install](#install)
- [API](#api)
- [Architecture](#architecture)
- [Testing and security](#testing-and-security)
- [Development](#development)
- [Metrics and logs](#metrics-and-logs)
- [License](#license)

## How it works

fareja has a **panel** (pages in Portuguese and English: the browser's language, or the PT/EN
links), an **API** under `/api/v1` for scripts and agents, and a **worker** that runs the
background jobs on a schedule kept in the database. People sign in with local accounts, or with
Mastodon or OpenID Connect providers listed in the config file; each has a level:

| Level | Sees and does |
|---|---|
| `viewer` | the summary, findings, accounts, repositories, runner use, rounds and exceptions |
| `editor` | ignores and reopens findings, adds and deletes exceptions, runs a round now |
| `admin` | everything, and manages the local accounts (`/admin/users`) |

Release notes are at `/release-notes` (and `/release-notes.json`).

The panel shows the running version at the top and, in the footer, where it runs. Once a day it looks
up the latest one in the public repository and registry and tells the administrators, on the page,
when there is a new version. Nothing about the installation is sent; `updates.check: false` in
`fareja.yaml` turns it off.

## What fareja looks at

On each forge, through its API only (docs/decisions/0003):

- accounts made since the last round, and accounts waiting for approval;
- repositories made since the last round, with where a mirror comes from;
- attached files with an executable, installer or archive extension; packages in the registry
  (GitLab); static sites outside the trusted groups (GitLab Pages);
- in the default branch of each repository that changed: Windows executables (MZ), files with an
  executable or macro extension, text that matches a stealer, miner or exfiltration pattern, CI
  workflows outside the trusted groups and their schedules;
- on Forgejo, the shared runner's time per repository in 24 hours.

To try a forge and a token before they go in the config file, or to compare a round with another
scanner, `fareja scan` runs one round and prints it as JSON, storing nothing and telling nobody:

```sh
FAREJA_T=... fareja scan -forge forgejo -url https://forge.example -token-env FAREJA_T
```

**Known gap:** Forgejo's API has no listing of files attached to issues, only to releases, so
those are not seen.

## Findings, rounds and exceptions

The worker runs a **round** over every forge in the config file's `forges:` list, one after the
other (one job per forge on `/rounds`), once a day at midnight by default (the schedule is kept in the database and shown on
`/rounds`, where editors also run one forge or all of them now). A round reads the accounts and
the repositories; a repository's content is read again only when it changed since its last full
read. A round stopped by a shutdown keeps what it found and queues itself again.

What a round finds is kept with a stable key, never deleted:

- **open** until someone **ignores** it, or an **exception** covers it;
- **gone** when its source was checked again in full and it was not there (or its repository was
  deleted). A source that failed this round, a repository too big to download, or a round that
  stopped midway never makes a finding go away. Found again, it opens again.
- **baseline** when it was already there the first time fareja looked at the forge: not news.
  A repository that could not be read on that first round counts the same way on its first good
  read.

The summary (`/`) shows each forge's last round, what is open (serious first) and what is new.
`/accounts` lists the accounts waiting for approval and the newest ones; `/repos` the
repositories that appeared after the first round, and those not read in full; `/runner` the
shared runner's use in the 24 hours before the last round.

An **exception** is what is expected: one finding (from its line on `/findings`), a repository,
or a group ending in `/`, optionally only one kind and one forge. They are made on
`/exceptions`, or on the server:

```sh
docker compose exec fareja /fareja exception add --forge gitlab --repo ops/fareja --reason "holds the patterns it looks for"
docker compose exec fareja /fareja exception list
```

fareja's own repository needs one: its code holds the patterns it looks for.

## Container image

The image is in our public registry; pulling needs no account. The compose file already uses it.

```bash
docker pull registry.gutocarvalho.net/images/fareja:latest
```

| Tag | Moves? |
|---|---|
| `X.Y.Z-BUILD` | Never. Pin this one in production. |
| `X.Y.Z` | To the newest build of that version. |
| `latest` | On every build. |

Built for linux/amd64 and linux/arm64. All tags: [fareja](https://gitlab.gutocarvalho.net/images/fareja/container_registry).

## Install

> **Want the whole stack?** [instala](https://gitlab.gutocarvalho.net/open/vigia/instala) puts the central panel, the sign-in and the modules you
> choose on one machine with a few commands; this section installs fareja on its own.

fareja is made and tested for containers: Docker Compose, described here, or
[Kubernetes](#on-kubernetes). Running it outside one is not recommended.

### 1. What you need

- Docker with compose, and an address behind HTTPS for fareja (e.g. `fareja.example.org`): the
  sign-in cookies need it.

```sh
git clone https://gitlab.gutocarvalho.net/open/vigia/fareja.git fareja && cd fareja
cp .env.example .env                 # the database password, image and port (compose reads it)
cp panel.env.example panel.env         # the panel's two secrets
cp worker.env.example worker.env       # the worker's: the forges' tokens
mkdir -p config && cp config.example.yaml config/fareja.yaml
```

Fill `.env` (`openssl rand -hex 24`), `panel.env` (two different `openssl rand -hex 32`) and
`worker.env` with the forges' tokens (`FAREJA_GITLAB_TOKEN`, `FAREJA_FORGEJO_TOKEN`): only the
worker holds them.

**The tokens.** One per forge, of an administrator account, read only:

- GitLab: a personal access token with `read_api` and `read_repository` (an administrator's, so it
  sees every project and the accounts waiting for approval);
- Forgejo: a token with `read:admin`, `read:repository`, `read:user` and `read:organization`.

Try one before it goes in the file: `fareja scan` (above) runs a round and prints it.

### 2. The config file

Everything fareja does is set in `config/fareja.yaml` (commented in
[`config.example.yaml`](config.example.yaml)): `base_url`, the language and look, the time zone,
your proxy's address, who signs in (`auth:`) and the forges (`forges:`: name, kind, address, the
variable with the token, your own groups, the runner limit, the largest repository to download).
Unknown keys are refused, and secrets are never in it: a key ending in `_env` names the variable
holding the value. fareja reads the file again every minute (a changed `forges:` counts from the
next round); a file that doesn't parse is refused and the last good one stays in use. A forge's
`name` keeps its history: renaming it starts it over.

### 3. Start

```sh
docker compose up -d
docker compose logs fareja            # "fareja X listening on :8080"
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz     # "not ready" while the database is down
docker compose exec fareja /fareja user add ana admin   # prints a password; admins set up TOTP
```

Point your reverse proxy at `127.0.0.1:8080`, open `base_url` and sign in.

### On Kubernetes

[`deploy/k8s.yaml`](deploy/k8s.yaml) has the panel in two replicas and one worker, with
their probes (`/livez`, `/readyz`), limits and a `PodDisruptionBudget`. Its first lines list the ConfigMap and the
Secrets it expects; you provide PostgreSQL and the route. The accounts and sessions are in the
database ([Several replicas](#several-replicas)), so no volume is needed.

**Outside a container: not recommended.** fareja is made and tested for containers, with Docker
Compose or Kubernetes. `go build -o fareja .` gives a binary for development; as an installation
it is not tested, and the container's isolation (read-only, no privileges) is lost.

### Several replicas

The panel can run more than once when nothing it needs is in `/data`. Give it a PostgreSQL role
of its own, so the worker cannot touch the accounts, and set `FAREJA_AUTH_DB` in the panel's
environment only:

```sql
CREATE ROLE fareja_auth LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE fareja TO fareja_auth;
\c fareja
CREATE SCHEMA auth AUTHORIZATION fareja_auth;
ALTER ROLE fareja_auth SET search_path = auth;
```

`FAREJA_AUTH_DB=postgres://fareja_auth:...@postgres:5432/fareja?sslmode=disable`. At the first start,
with `/data` still mounted, fareja takes in the accounts, tokens and ended sessions it finds there;
from then on it uses only the database. The files stay as they were: going back to them brings
back an account disabled or a token revoked since. The worker stays at one.

### Upgrading

In production pin the immutable `X.Y.Z-BUILD` tag in `.env` (`FAREJA_IMAGE`); to upgrade, change
it to the new release (see [CHANGELOG](CHANGELOG.md)) and run
`docker compose pull && docker compose up -d`. fareja migrates its tables at start.

## API

Everything the panel shows is under `/api/v1`, on goweb's API standard. The contract is at
`/api/v1/openapi.json` and explained on `/api-docs`.

**Tokens.** Signed in, make a read token on `/api-docs` (1, 7 or 30 days). A token that writes is
made on the server, printed once:

```sh
docker compose exec fareja /fareja token add my-script --days 30 --scope read --scope findings:write
docker compose exec fareja /fareja token list
docker compose exec fareja /fareja token revoke <id>
```

| Route | Needs | What |
|---|---|---|
| `GET /api/v1/health` | token | database, worker and config file |
| `GET /api/v1/summary` | token | each forge, its last round and what is open |
| `GET /api/v1/findings` | token | findings, newest first (`forge`, `state`, `kind`, `new`, `limit`, `offset`) |
| `GET /api/v1/rounds` | token | rounds, newest first (`forge`, `limit`, `offset`) |
| `GET /api/v1/accounts` | token | the forges' accounts, waiting for approval first (`forge`, `limit`, `offset`) |
| `GET /api/v1/repos` | token | new repositories, or with `list=unread` the ones not read in full (`forge`, `limit`, `offset`) |
| `GET /api/v1/runner` | token | the shared runner's use, heaviest first (`forge`, `limit`, `offset`) |
| `GET /api/v1/exceptions` | token | the exceptions (`forge`, `limit`, `offset`) |
| `POST /api/v1/findings/{id}/ignore` | `findings:write` | mark a finding as fine |
| `DELETE /api/v1/findings/{id}/ignore` | `findings:write` | open it again |

```sh
curl -s -H "Authorization: Bearer $TOKEN" "https://fareja.example.org/api/v1/findings?new=true&limit=20"
```

## Architecture

```
browser ──HTTPS──▶ reverse proxy ──▶ fareja (panel + API) ──▶ PostgreSQL (or a SQLite file)
                                     fareja worker ──────────▶ same database (schedule, queue, rounds)
                                       └──HTTPS, GET only──▶ GitLab / Forgejo APIs (read-only tokens)
config/fareja.yaml ──▶ both (read again every minute)
```

Go, one static binary, server-rendered pages without inline code, shared code from
[goweb](https://gitlab.gutocarvalho.net/open/base/goweb) (sign-in, API, tokens, jobs, config,
database) and the look from [open/base/ui](https://gitlab.gutocarvalho.net/open/base/ui).

**Where data lives.** The database holds the rounds, the findings with their history, the
repositories and accounts seen, the runner's use, the exceptions, the worker's schedule and queue,
and the last good copy of the config file. Nothing from a forge is written to disk. The data directory (`/data`) holds the local
accounts (`users.json`), the API tokens (`tokens.json`, hashed) and the sessions ended by
sign-out (`sessions.json`). With `FAREJA_AUTH_DB` they are in the
database instead. Why the config is one file: [decision 0002](docs/decisions/0002-yaml-first-config.md).

**Reporting to vigia** (optional, off by default): with `vigia_central` in the config file the
worker sends after each forge's round a summary of it (counts only, never a repository, an
account or a finding: [decision 0007](docs/decisions/0007-report-counts-only.md)) to the family's
central platform, outbound only. The token variable (`VIGIA_CENTRAL_TOKEN`) goes in
`worker.env`; set `instance:` too, or the platform sees the container's host name. With
`panel: false` the installation is headless. See `report.go`.

## Testing and security

GitLab CI runs on every push: `go vet`, a `gofmt` check, the tests on SQLite and again on
PostgreSQL, govulncheck, and the shared security stage (betterleaks, govulncheck and trivy block;
gosec, semgrep, hadolint, yamllint, shellcheck and poutine inform). The image is published only
from `main`. The tests run the real routes, templates and sign-in: security headers on every
response and no inline code in any page, sign-in and CSRF on the forms, tokens and scopes on the
API, the contract against the routes, the config file's reloading and last good copy, the
worker's schedule and "run now", a round stopped midway, accounts that take their tokens with them
when removed, and the rounds' rules (baseline, gone only when checked, exceptions) on both
databases. The forge readers run against fake forges; a request to a forge is always a GET, and a
redirect is refused.

The image is distroless, runs as nonroot with a read-only filesystem and no capabilities.

**What is inside: the SBOM.** Each image carries the list of the packages and Go modules in it (SPDX), one per
platform, attached in the registry. To read it without pulling the image:

```sh
docker buildx imagetools inspect registry.gutocarvalho.net/images/fareja:latest \
  --format '{{json (index .SBOM "linux/amd64").SPDX}}' > fareja.spdx.json
```

`trivy sbom fareja.spdx.json` lists the vulnerabilities known today in the Go modules. For the packages of the base
image too, scan the image itself: `trivy image registry.gutocarvalho.net/images/fareja:latest`.

Report a vulnerability to contato@gutocarvalho.net, not in a public issue.

## Development

[AGENTS.md](AGENTS.md) is the guide for changing fareja, by hand or with a coding agent: the
commands, a map of the code and the rules a change must keep, with the tests that guard each one.
Costly choices are in [docs/decisions/](docs/decisions/).

## Metrics and logs

The pages link to [Relata](https://relata.gutocarvalho.net), to report a problem or ask for a feature: plain links with
the app's name and version, and nothing is sent until a click. `feedback.show: false` takes them off, `feedback.url` names
another Relata.

With `metrics.listen` set in `fareja.yaml` (`127.0.0.1:9090`; in a container `":9090"`), the panel answers `GET /metrics` on that port, in the Prometheus text
format: `http_requests_total` and `http_request_duration_seconds` by route pattern,
`app_health_status` (each check of `/api/v1/health`: 0 ok, 1 degraded, 2 down),
`app_health_last_ok_timestamp_seconds`, `app_info`. It asks for no token: publish the port on
127.0.0.1 only and never forward it from the reverse proxy.

The log is one JSON object per line on stderr, plain text on a terminal.

## License

MIT. See [LICENSE](LICENSE).

# Changelog

All notable changes to fareja. Versions follow [SemVer](https://semver.org/); images are
published as `registry.gutocarvalho.net/images/fareja:<version>-<build>`.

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

# Decisions

One short file per decision that would be expensive to change later: the data model, how
sign-in works, which grants the app needs, what is stored where and for how long, an
external service it depends on. Small choices that the code and its tests already explain
don't need one.

- Name: `NNNN-short-title.md`, numbered in order (`0002-...`, `0003-...`). Never renumber.
- Copy [`0000-template.md`](0000-template.md). Keep it to one screen.
- A decision is never edited to say something else: write a new one that supersedes it and
  set the old one's status to `Superseded by NNNN`.
- Write it in the same commit as the change it explains, or before it.

The template comes with [0001](0001-record-decisions.md),
[0002](0002-yaml-first-config.md) (YAML-first configuration) and the template's 0003, here
[0005](0005-env-only-secrets.md) (the environment holds only secrets and bootstrap) and the
template's 0004, here [0006](0006-names-and-files.md) (one name per app, the files and folders):
they are the app's decisions too.

fareja's own: [0003](0003-read-forges-through-the-api.md) (read the forges through the API),
[0004](0004-findings-and-exceptions.md) (findings and exceptions),
[0007](0007-report-counts-only.md) (what is reported to vigia: counts only) and
[0008](0008-several-replicas.md) (several replicas of the panel).

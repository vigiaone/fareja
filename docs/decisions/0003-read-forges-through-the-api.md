# 0003. Read the forges through their API, from outside

- Status: Accepted
- Date: 2026-12-21

## Context

fareja replaces two scripts that ran on the forge hosts themselves. They read the forge's
database with `psql` and walked the bare repositories on disk with `git`. That works, but it ties
the scanner to each host (root, the container names, the database schema of one version) and
gives no history and no panel.

A read-only test on 2026-12-20 showed that the APIs of GitLab (v4) and Forgejo (v1) cover what the
scripts read: accounts (including the ones waiting for approval), projects, uploads, packages,
static sites and, on Forgejo, the Actions tasks. Two gaps: Forgejo has no listing of files
attached to issues (only release assets), and no endpoint for Actions schedules (they are read
from the workflow files instead).

## Decision

fareja runs away from the forges and reads them only through their HTTP API, with a read-only
token of an administrator account (GET only, redirects refused so the token stays on the forge).
The content of a repository is read from the forge's own `.tar.gz` of its default branch,
streamed and read in memory with caps (archive size, file size, hits per kind); nothing from
someone else's repository is written to disk. A repository is read again only when its activity
is newer than its last full read, minus an hour of margin: a forge may update its activity time
lazily, so a push just before a round could look older than it is. The read counts from the start
of the round that made it, and a repository that failed is tried again next round.

What the forge's listing says is off (Forgejo's `has_releases`, `has_actions`) is not asked for:
the answer would be a 404, and a WAF in front of the forge may ban the scanner's address after a
burst of them.

Checks that need the host itself (the shared CI runner's processes, containers and firewall) stay
outside the API reader: they come from a small command on that host, called the way the old
script did.

## Consequences

- One installation can watch several forges, with history, a panel and one place for exceptions.
- Coverage depends on the API: the issue attachments of Forgejo are not seen (known gap, in the
  README). A forge upgrade can change a field; the readers are tested against fakes built from
  the forges' own API descriptions.
- The tokens are powerful even when read-only (an administrator sees every private repository):
  they live in the secret store, are named by `*_env`, and never appear in an error or a page.
- Revisit if an API stops covering a check, or if reading archives costs the forges too much.

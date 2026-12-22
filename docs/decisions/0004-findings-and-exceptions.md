# 0004. What a finding is, how it goes away, and what an exception covers

- Status: Accepted
- Date: 2026-12-21

## Context

A round over a forge can be cut short (a shutdown, a timeout), a source can fail (a forge's
502, an archive too big to download), and the first look at a forge finds everything that was
already there. The template's model (rows a person adds and deletes) does not fit: findings come
from the scanner, and a person must be able to trust that "gone" means gone and "new" means new.
Changing this later means rewriting every stored finding, hence this record.

## Decision

- **One row per finding, never deleted**, keyed per forge on a hash of the forge kind, the kind,
  the repository and an **ident** (`scan.Key`): what makes it the same thing next round.
  - An attachment or a package: the forge's id and its name. Resized, it is the same finding;
    renamed, a new one, so "it is fine" given to `setup.exe` does not cover what replaced it.
  - What a repository has at most one of (a site, heavy use of the runner): nothing. A
    repository heavy on the runner every day is one finding, not one a day (an early draft put
    the day in the key).
  - A content hit: its **full** detail (file and what matched), before the text is cut to
    `scan.MaxText` for storage. Two hits that differ only past the cut are two findings (an
    early draft keyed on the cut text, so a new one could hide behind an old one).

  The detail is what is shown; a finding found again takes the newest one (the minutes, a size).
- **Ignored ends when a finding comes back.** Ignored and still there, it stays ignored; gone and
  then found again, it is a new occurrence: it opens again and is news (no longer baseline). A person looks at it once more
  (a repository heavy on the runner again a month later is not covered by last month's look).
- **States**: *open*; *ignored* (a person said it is fine: `ignored_at/by`, undone by reopen);
  *excepted* (open, but an exception covers it: worked out when read, nothing stored on the
  finding); *gone* (`gone_at`). Seen again, a gone finding opens again.
- **Baseline**: what the first complete round of a forge (the seed) finds is baseline, not news;
  so is what a source finds the first time it is checked in full on a repository that already
  existed (a repository that failed during the seed does not raise all it holds later).
- **Gone only after a full re-check**: a finding goes away only when its source was checked in
  full in this round on that repository and did not find it, or the repository itself is gone. A
  stopped round, a failed source or a repository too big to read retires nothing.
- **Exceptions** match by forge (empty = every forge), kind (empty = every kind) and either one
  finding (its key) or a repository: `group/repo` is that repository only, `group/` (ending in
  `/`) is every repository whose path starts with it. Empty repository and no key is refused: it
  would hide a whole forge. An exception never changes a finding; deleting it shows them again.

## Why it differs from the template

The template has no findings; the rule here is that what the scanner says must not be lost or
retired by a partial look. Keying on the full text costs nothing (the hash is fixed size) and
closes a hiding place. Exceptions are by path prefix only because that is how groups are named
on both GitLab and Forgejo; a pattern language would be harder to audit.

## Consequences

- Findings grow without end; a forge with a lot of churn keeps them all. Revisit with a retention
  rule (for example: gone and older than a year) if the table gets big.
- A change to what goes into a key (a content rule's detail text, an ident) makes new keys:
  every finding of that kind looks new once. Such a change belongs in the CHANGELOG, or is done
  with a re-key step. The shown detail of an attachment, a package or heavy use can change freely.
- An exception with a `/` at the end covers repositories created later in that group; that is
  intended (expected groups), and the exceptions page shows each one with its reason.
- Subgroups (GitLab's `group/sub/`) are covered by the same prefix rule. Revisit if people need
  an exception that expires, or one that matches something other than a path prefix.

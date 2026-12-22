# 0007. What fareja reports to vigia: counts per forge, never the findings

- Status: Accepted
- Date: 2026-12-22

## Context

fareja can report to vigia, the family's central platform (`report.go`, goweb decision 0013).
What it finds is about other people's repositories: paths, account names, the text that matched
a pattern. The platform shows an organization's data to everyone in it, has its own sign-in and
keeps what it receives. Sending the findings would copy that detail to a second place with a
second set of readers, and once sent it cannot be taken back. The shape is agreed with the
platform (goweb's `report.FarejaForge`), so changing it later means a release on both sides.

## Decision

- **One item per forge, kind `forge`, keyed by the forge's name in the file**, queued in the
  same transaction as the forge's round (complete, interrupted or failed), so the platform's
  copy is always some round's state and never ahead of the database.
- **Counts only**: the forge's kind, the round's state, end time and whether it was the first,
  repositories listed, read and failed, open findings (serious, new, by kind), accounts waiting
  for approval, repositories new in seven days. The same numbers as the summary page.
- **Never** a repository, an account, an exception, a finding's detail or an error's text. The
  platform links to fareja's own panel for those, behind its sign-in
  (`centraliza install url <id> <panel>`). `TestReportForge` checks that names and texts from
  the fake forge do not appear in what is queued.

## Consequences

- The platform answers "is anything wrong on our forges, and how much" without becoming a second
  copy of the findings; looking closer always goes through fareja's own permissions.
- A failed round still reports, with the counts still open, so the platform sees a forge that
  stopped being read instead of an old good round.
- Sending more (a finding per item, for instance) needs a new kind in goweb, a new check in the
  platform, and a new decision here.

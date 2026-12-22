# 0008. The panel can run several replicas

- Status: Accepted
- Date: 2026-12-22

## Context

The local accounts, the API tokens and the ended sessions were files in `/data`, so the panel had
to be one container. Everything else was already in the database, and the rounds are the worker's,
which stays one.

## Decision

`FAREJA_AUTH_DB` puts them in a database, with a PostgreSQL role the worker does not have:
[decision 0005 of go-app-template](https://gitlab.gutocarvalho.net/open/base/go-app-template/-/blob/main/docs/decisions/0005-panel-state-in-a-database.md),
as it is. Without the variable nothing changes.

## Consequences

- The panel can be replaced without a gap. The worker still has one: a round queues itself again.
- After going back to the files, an account disabled or a token revoked meanwhile works again.

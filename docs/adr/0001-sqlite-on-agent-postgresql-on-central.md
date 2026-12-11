# ADR-0001: SQLite on the agent, PostgreSQL on the central, behind EventStore

- Status: Accepted (amended by ADR-0013, ADR-0027)
- Date: 2026-11-13

## Context

The agent runs on servers it is meant to protect. A database server there would
add a listening port, a second service to harden and a dependency that can be
down exactly when it is needed. The agent must keep working and buffering when
the network or the central is unavailable. The central has the opposite profile:
many concurrent writers, multi-server queries and, in SaaS mode, tenant isolation.

## Decision

- The agent stores data in SQLite in WAL mode at `/var/lib/otea/otea.db`,
  mode 0600, owned by the service user.
- The central stores data in PostgreSQL, with Row-Level Security on `tenant_id`
  in SaaS mode.
- All data access goes through the `EventStore` trait defined in `otea-core`.
  Implementations live in `otea-store` (features `sqlite`, `postgres`) using
  `sqlx`. No other crate contains SQL or depends on `sqlx`.
- The SQLite database doubles as the uplink queue when a central is configured.

## Consequences

- No port and no credentials on the agent; protection is by file permissions.
- The agent is autonomous and survives network loss without losing events.
- Two implementations and two sets of migrations must be kept in step; a shared
  conformance test suite runs against both backends.
- SQLite has a single writer: all writes go through one task, which also makes
  the hash chain ordering trivial.
- Schema differences between engines are hidden by the trait, so queries are
  written twice; the trait must stay small to keep that cost low.
- A retention policy is required so the agent database stays bounded.

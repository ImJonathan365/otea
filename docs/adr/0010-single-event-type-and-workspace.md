# ADR-0010: One Event type across a Cargo workspace of small crates

- Status: Accepted (amended by ADR-0017, ADR-0018)
- Date: 2026-11-13

## Context

Otea grows by adding independent detection modules (logs, file integrity,
eBPF) whose output must be stored, displayed, correlated and transmitted in the
same way. The project must also stay understandable for a small team.

## Decision

- A Cargo workspace with small crates, each with one responsibility:
  `core`, `platform`, `store`, `logwatch`, `responder`, `integrity`,
  `ebpf-monitor`, `analyst`, `api-types`, `protocol`, plus the binaries and
  `dashboard/`. Publishable crates use the `otea-` prefix.
- `otea-core` defines the shared vocabulary: `Event`, `Alert`, `Action`,
  `Severity`, configuration types and the `EventStore` trait. It performs no I/O.
- Every module emits the same `Event` type. Module-specific data goes in typed
  `EventKind` variants and a small attribute map, not in parallel types.
- Dependency direction is enforced: feature crates depend on `core` (and
  `platform`), never on each other; only binaries wire them together.
- `api-types` (HTTP and socket DTOs) and `protocol` (agent-central messages) are
  separate from `core` so internal types can evolve without breaking clients.

## Consequences

- Storage, API, dashboard, analyst and uplink are written once for all modules.
- Correlation across modules is natural because everything shares one timeline.
- `EventKind` becomes a central enum; adding a variant touches `core`. This is
  accepted as the review point for new event kinds.
- Conversions between `core`, `api-types` and `protocol` types are explicit
  boilerplate, which is the price of stable external contracts.
- Compile times and the dependency graph stay manageable; a module can be
  disabled or developed in isolation.
- Two crates were added to the original list: `platform` (ADR-0009) and `store`
  (ADR-0001).

# ADR-0005: Events form a hash chain

- Status: Accepted (amended by ADR-0013, ADR-0023)
- Date: 2026-11-13

## Context

An intruder who gains access to the host will try to remove traces. The event
store is evidence, so local modification or deletion of events must be detectable.

## Decision

- Each event stores `prev_hash` and `hash`, where
  `hash = BLAKE3(prev_hash || canonical_bytes(event))`.
- `canonical_bytes` is a versioned, deterministic binary encoding defined in
  `otea-core` (fixed field order, length-prefixed values). It is not JSON.
- The first event of a database chains from a random genesis value stored with
  the chain format version.
- Appends are serialized through one writer; `seq` is strictly increasing with
  no gaps.
- `otea verify` recomputes the chain and reports the first broken `seq`.
- Alerts and action state changes are appended as events so they are covered.
- External anchoring: with an uplink, the agent reports its chain head
  periodically and the central checks continuity. In standalone mode, the head
  can be exported as a signed checkpoint.
- Retention deletes whole prefixes only and records a signed checkpoint of the
  last removed hash, so the remaining chain still verifies.

The chain is part of Phase 1 so the storage format does not change later.

## Consequences

- Editing, reordering or deleting events in the middle is detected.
- Truncating the tail or rebuilding the whole chain is only detected with an
  external anchor. In standalone mode without one, a root attacker can rewrite
  history; this limit is documented in `security-model.md`.
- The canonical encoding becomes a compatibility contract: changes need a
  version bump and a migration note.
- A small, constant cost per append; a single-writer design is mandatory.

# ADR-0027: Two-tier local storage: security events and activity log

- Status: Accepted
- Date: 2026-11-15
- Amends: ADR-0001 (two SQLite files on the agent), ADR-0013 (retention of the
  new tier)

## Context

The principle "only security-relevant observations are stored" leaves three
features without history: hunting queries (Phase 3), sequence rules (Phase 3)
and evidence capture. An alert about a shell needs to show what the process
did in the minutes before. Storing everything without limit would turn Otea
into a SIEM, against `vision.md`. This ADR resolves the open decision in
`architecture.md` about what is stored when no rule matches.

## Decision

| Tier | Content | File | Default retention | Integrity |
|------|---------|------|-------------------|-----------|
| Security events | Alerts, actions, system events, AI audit, evidence, activity seals | `otea.db` (unchanged) | 90 days, `max_db_size` (unchanged) | BLAKE3 chain per event (ADR-0005) |
| Activity log | Normalized observations from the probes that raise no alert: executions, privilege changes, outbound connections; from Phase 2, opens of sensitive paths and DNS | `activity.db` | 48 hours or 256 MB, whichever comes first | Sealed by blocks |

1. **Block sealing.** Every 5 minutes, or every 10,000 records if that comes
   first, the writer closes a block and computes a BLAKE3 hash over the
   canonical serialization of its records. The seal is recorded as an
   `ActivityBlockSealed` event in the security chain, with the id range, the
   record count and the hash. `otea verify` also checks the blocks still
   within retention; blocks already deleted by retention keep their seal and
   are reported as `expired`, not as an error.
2. **Aggregation.** Repeated observations with the same key within a
   60-second window are stored as one record with a counter and first and
   last time. Keys: execution = (executable path, parent path, UID,
   container); connection = (executable path, UID, destination address and
   port). The exact values are configurable within limits.
3. **Context survives the alert.** When a rule raises an alert, the related
   activity is copied, bounded in size, into the security event: ancestors of
   the process (up to 8 levels) and recent connections and executions of the
   same PID and its children within the rule's window. The context therefore
   does not disappear after 48 hours.
4. **Visible eviction.** If the size cap forces deletion of records before
   their retention is reached, an `ActivityEvicted` event is generated with
   the count and the time range. An attacker who floods the system to push
   evidence out leaves a trace.
5. **Always local.** The activity log never leaves the host by default: the
   uplink to the central sends security events only. It is queried locally
   through the CLI and, from Phase 3, through MCP under the same rules as
   ADR-0020 and ADR-0021.
6. **Same data rules.** Field provenance, the untrusted data envelope and
   masking before storage, exactly as for security events. File mode 0600.
7. **Configurable, on by default.** `[activity] enabled`, `retention` (minimum
   1 hour, maximum 30 days) and `max_size`. If it is disabled, `check-config`
   warns that hunting and alert context are limited.
8. **Phases.** Phase 1: table, writing, aggregation, retention, cap, sealing
   and verification, and context copy into the alert. Phase 3: hunting queries
   and reading through MCP.

`activity.db` is a second SQLite database in WAL mode under `data_dir`,
accessed only through `otea-store` like `otea.db` (ADR-0001).

## Consequences

- Hunting, sequence rules and evidence capture have up to 48 hours of history
  without the security tier growing with normal host activity.
- Otea still is not a SIEM: the activity history is short, bounded and local.
- Two databases and two retention policies: `max_db_size` bounds `otea.db`
  and `max_size` bounds `activity.db`; the documented disk bound is their sum
  plus the WAL files.
- Seals add one security event per block, at most one every 5 minutes under
  normal load.
- A record must not change after its block is sealed, so aggregated records
  are final once their aggregation window closes.
- Aggregation loses the individual occurrences inside a window (for example
  each PID). The copy of context into the alert is what preserves detail for
  the cases that matter; how per-PID context is obtained from aggregated
  records is an open point for the implementation (`architecture.md`).
- Masking applies before storage, so a masked value cannot be recovered later
  from the activity log.
- Tampering with a retained block is detected by `otea verify`; deleting the
  whole file is detected by seals without blocks. Root can still rebuild both
  files unless an external anchor exists (ADR-0023).
- Host footprint: `activity.db` and its WAL files are added by ADR-0026.
- New threats T-ACT-1 to T-ACT-4 are in `security-model.md`.
- Which tier holds baseline deviation events (Phase 2) is not decided here;
  it belongs to the Phase 2 file.

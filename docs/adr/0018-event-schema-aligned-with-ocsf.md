# ADR-0018: Event schema aligned with OCSF

- Status: Accepted
- Date: 2026-11-15
- Amends: ADR-0010 (shape of the single `Event` type)

## Context

ADR-0010 fixed one `Event` type for every module, with project-specific kinds
(`SshAuthFailed`, `HttpSuspiciousPath`, ...). With eBPF as the first source,
events now describe processes, files, network connections and authentication.
Operators and AI clients benefit from a schema they already know, and exports
must be consumable by other tools without a custom mapping.

## Decision

- Otea keeps a single `Event` type (ADR-0010 stands).
- Its classes and field names are aligned with the Open Cybersecurity Schema
  Framework (OCSF), for example Process Activity, Network Activity, File System
  Activity and Authentication.
- The export format and the format of the local API, the MCP interface and the
  central API is OCSF JSON.
- Fields specific to Otea go in one documented OCSF extension:

| Extension field | Meaning |
|-----------------|---------|
| `seq` | Per-host sequence number (ADR-0005) |
| `prev_hash`, `hash` | Hash chain (ADR-0005) |
| Field provenance | `trusted` or `untrusted` per field (ADR-0021) |

- The internal Rust type stays typed and compact; OCSF JSON is produced at the
  boundary. The canonical bytes used by the hash chain remain the versioned
  binary encoding of ADR-0005, not JSON.
- The OCSF schema version that Otea targets is recorded with the event format
  version.

## Consequences

- Events can be exported to tools that understand OCSF; migration between a
  hosted and a self-hosted central is a plain export (ADR-0019).
- AI clients and analysts meet familiar field names.
- OCSF is large; Otea implements only the classes it emits and documents them.
- Mapping decisions are needed per event kind, including alerts, actions and
  Otea's own audit events. They are reviewed in `otea-core` like new event
  kinds were under ADR-0010.
- Otea has three severities; OCSF defines more. The mapping is an open
  decision (`architecture.md`).
- Schema upgrades of OCSF must be tracked; the event format version protects
  stored data.

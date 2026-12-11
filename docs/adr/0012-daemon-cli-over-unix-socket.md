# ADR-0012: Daemon and CLI split over a group-owned Unix socket

- Status: Accepted (amended by ADR-0030)
- Date: 2026-11-13

## Context

Detection and response must run continuously with privileges, while operators
need to query state and manage blocks. Requiring `sudo` for every query
encourages running everything as root, and a TCP control port would add network
attack surface.

## Decision

- From Phase 1.5, `otead` is a systemd service holding the privileges and
  state; `otea` is an unprivileged client.
- They communicate over a Unix domain socket at `/run/otea/otead.sock`,
  mode 0660, owner `otea:otea`, in a directory with mode 0750.
- Authorization is membership of the group `otea`. No `sudo` is needed.
- The daemon reads the peer credentials (`SO_PEERCRED`) and records the calling
  uid on every mutating request as an event.
- The socket speaks the same request and response types as the local HTTP API
  (`otea-api-types`), so there is one API surface with two transports.
- Phase 1 ships a single foreground binary; its pipeline lives in library crates
  so the split does not rewrite logic.

## Consequences

- No network exposure for control; access is governed by ordinary file
  permissions that administrators already understand.
- Membership of group `otea` is equivalent to administering Otea on that
  host (including unblocking addresses). It must be granted deliberately and is
  documented as such.
- A read-only versus read-write split (for example a second group or socket) is
  not provided initially; open point if a monitoring-only role is needed.
- The daemon must validate every request as untrusted input even though the
  peer is local.
- systemd `RuntimeDirectory` creates and cleans the socket directory.

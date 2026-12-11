# ADR-0023: External chain anchoring and agent heartbeat

- Status: Accepted
- Date: 2026-11-15
- Amends: ADR-0005 (external anchoring in standalone mode; continuity and
  heartbeat in fleet mode)

## Context

ADR-0005 accepts that truncating the tail of the chain or rebuilding it
entirely is only detectable with an external anchor, and that a standalone
host has none: a root attacker can rewrite history. It mentions an exported
signed checkpoint without defining where it goes. In a fleet, an attacker who
stops or blinds an agent produces silence, and silence was not an alert.

## Decision

Standalone:

- The operator can configure an external anchor: a signed checkpoint of the
  chain head (sequence number, head hash, time) sent periodically to an
  append-only destination chosen by the operator.

| Destination (examples) | Property relied on |
|------------------------|--------------------|
| HTTP endpoint | Receiver stores and never overwrites |
| Remote syslog | Receiver is another machine |
| Storage with retention lock | Objects cannot be changed or deleted |

- Where a TPM exists, checkpoints can optionally be sealed with it.
- The anchor is opt-in, outbound only, and off by default.
- `otea verify` can check the local chain against anchored checkpoints.

Fleet:

- The central verifies the continuity of each agent's chain (ADR-0005).
- Agents send a heartbeat; the central raises an alert when an agent has sent
  none within a configurable period.

The checkpoint and signature formats carry an algorithm identifier (ADR-0024).

## Consequences

- The residual risk "root rebuilds the chain" becomes detectable even in
  standalone mode, provided the operator configured an anchor and the
  destination is outside the attacker's reach.
- Without an anchor the limitation of ADR-0005 remains and stays documented.
- A new outbound channel and its credentials are attack surface: threats and
  controls are in `security-model.md`. Credentials are loaded through systemd
  credentials.
- The checkpoint reveals only a sequence number, a hash and a time; no event
  content leaves the host through the anchor.
- The signature proves origin; tamper evidence comes from the append-only
  destination. Where the host signing key lives when no TPM is present is an
  open point for the Phase 4 file.
- Heartbeat alerts depend on a sensible default period and on distinguishing
  planned stops (a stop reported by the agent) from silence.
- Schedule: anchoring in Phase 4, heartbeat in Phase 6.

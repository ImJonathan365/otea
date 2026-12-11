# ADR-0016: Runtime behavior first; log-based blocking deferred

- Status: Accepted
- Date: 2026-11-15

## Context

The first roadmap started with log-based detection of SSH brute force and HTTP
path scanning, answered with source address blocks. Since then the threat
picture has been restated:

- AI-assisted attackers find and exploit vulnerabilities quickly and often log
  in with valid credentials. Neither leaves a brute-force pattern in a log.
- Blocking by source address is weak against distributed attacks.
- fail2ban and CrowdSec already cover log-based blocking well.

What stays constant across entry vectors is what an intruder does afterwards:
runs processes, escalates privileges, touches files and secrets, opens
connections.

## Decision

- The priority of Otea is detection of post-intrusion behavior at runtime
  (processes, privileges, files, secrets, network), independent of how the
  attacker got in.
- eBPF is the first event source and moves to Phase 1. Phase order follows
  what differentiates the project: runtime behavior, baseline, AI interface.
- Detection of SSH brute force and HTTP path scanning is deferred to an
  unscheduled future item (see "Future" in `roadmap.md`).
- When it arrives, it will be a set of declarative rules (ADR-0017) over log
  sources (journald, nginx) provided by `otea-logwatch`. It will not be
  special-purpose detector code.

## Consequences

- Phase 1 needs the eBPF toolchain, kernel feature probing and the privileges
  to load programs from the start (see the privilege budget in
  `security-model.md`).
- The first release does not replace fail2ban or CrowdSec; it complements them.
  The documentation must say so.
- `otea-logwatch` is kept in the workspace but has no deliverable until the
  log-based rules are scheduled.
- Threats that concern log sources (T-DAEMON-2, T-DAEMON-4) stay in the
  security model and apply when log sources are implemented.
- Behavior detections may call for responses other than an address block; no
  such action is added by this ADR (see "Open decisions" in `architecture.md`).
- Earlier ADRs refer to phases by their old numbers; the mapping is in
  `adr/README.md`.

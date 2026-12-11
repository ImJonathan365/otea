# ADR-0007: Least privilege, service hardening, minimal unsafe, fuzzing

- Status: Accepted (amended by ADR-0028)
- Date: 2026-11-13

## Context

The daemon parses attacker-influenced input and changes firewall state. If it
ran as full root, any bug in it would be a full host compromise. A security tool
must not make the host less secure.

## Decision

- The daemon runs as the dedicated user `otea`, never as full root, from
  Phase 1.5 on.
- It receives only the capabilities each phase needs, through
  `AmbientCapabilities` and `CapabilityBoundingSet` in the systemd unit
  (`CAP_NET_ADMIN` first; see the privilege budget in `security-model.md`).
- The unit applies systemd sandboxing: `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, restricted address families and namespaces, a
  system call filter, memory and task limits.
- A dedicated AppArmor profile confines file, network and execution access to
  what the daemon needs (`nft`, `journalctl`, its own directories).
- `unsafe` is forbidden by default (`#![forbid(unsafe_code)]`). A crate that
  needs it (expected: eBPF) relaxes the lint locally; every block carries a
  `SAFETY:` comment and gets a security review.
- Every parser of untrusted input has a fuzz target and property tests, and is
  written to return errors instead of panicking.

## Consequences

- A compromised daemon is limited to its capabilities and its own files.
- Each new feature must state the privilege it needs; requests for broad
  capabilities (`CAP_SYS_ADMIN`) are treated as design problems to solve first.
- Hardening options can break features in non-obvious ways; each phase tests
  under the real unit, not only in the foreground.
- Phase 1 runs in the foreground as root on the test laptop; this is a known,
  temporary exception removed in Phase 1.5.
- eBPF (Phase 3) needs `CAP_BPF` and `CAP_PERFMON`; a separate minimal loader
  process is to be evaluated then.
- An SELinux policy will be needed for the RHEL family.

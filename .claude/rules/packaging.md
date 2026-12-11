---
paths:
  - "packaging/**"
---

# Packaging rules (Phase 1.5)

- The host footprint is the closed list in ADR-0013 as amended by ADR-0026 and
  ADR-0027. Adding any file, directory, user, unit or timer requires a new ADR
  first.
- systemd unit: start from the baseline in `docs/security-model.md` section 4.
  Capabilities are `CAP_NET_ADMIN`, `CAP_BPF`, `CAP_PERFMON`; never
  `CAP_SYS_ADMIN` (ADR-0028). Do not relax a hardening option without a
  comment and `security-auditor` review. The author checks the result with
  `systemd-analyze security otead`.
- Use `StateDirectory`, `RuntimeDirectory` and `sysusers.d`; do not create
  directories or users by hand in scripts.
- Maintainer scripts implement ADR-0013 exactly: `remove` deletes the nftables
  table, unit, AppArmor profile and binaries and keeps config, rules and data;
  `purge` also deletes `/etc/otea`, `/var/lib/otea` and the `otea` user.
- Scripts are POSIX `sh`, `set -e`, idempotent and never touch anything
  outside the footprint.
- The AppArmor profile lists only the paths and capabilities the daemon needs.

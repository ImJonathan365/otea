# ADR-0014: Integrity baseline signed offline with an SSH key

- Status: Accepted
- Date: 2026-11-13

## Context

The file integrity monitor (Phase 2) compares files against a signed baseline.
If the signing key lived on the monitored host, an intruder with root could
change files and re-sign the baseline (T-DAEMON-10). Operators already manage
SSH keys, often with passphrases or hardware tokens.

## Decision

- The baseline is signed with the SSH signature format
  (`ssh-keygen -Y sign -n otea-baseline`) using a dedicated ed25519 key.
- The private key lives on the operator's workstation, never on a monitored host.
  Passphrase protection is recommended; hardware-backed keys (`ed25519-sk`) work
  without extra code.
- The host holds only `/etc/otea/baseline_signers` (allowed signers format,
  root-owned, 0644) and verifies with the `ssh-key` crate.
- Workflow:
  1. `otea baseline create` on the host writes an unsigned manifest.
  2. The operator copies it to the workstation and signs it with `ssh-keygen`.
  3. `otea baseline install <manifest> <signature>` verifies and activates it.
- In fleet mode (Phase 5) the dashboard may help move manifests and signatures,
  but the central never holds the private key.

## Consequences

- A root intruder can still stop or blind the monitor, but cannot produce a
  baseline that verifies; the attempt itself is visible.
- No new key format or tooling for operators: standard OpenSSH commands.
- Re-baselining after system updates needs the operator. Open decision for
  Phase 2: accept changes that match package manager checksums (`dpkg --verify`,
  `rpm -V`) automatically, as a reported event rather than a silent update.
- Adds the `ssh-key` crate (see `tech-stack.md`).

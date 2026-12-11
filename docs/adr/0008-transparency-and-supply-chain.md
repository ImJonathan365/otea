# ADR-0008: Transparency: no obfuscation, signed packages, reproducible builds, SBOM

- Status: Accepted (implementation deferred until the base is solid); paths and uninstall amended by ADR-0013; algorithm agility amended by ADR-0024
- Date: 2026-11-13

## Context

Operators give a security agent privileges on their servers. They need to be
able to verify what it is, what it contains and what it does. Software that hides
itself is indistinguishable from malware.

## Decision

- No obfuscation, packing, anti-debugging or self-hiding of any kind. Process
  names, file names and paths are plain and standard.
- Standard locations only: `/etc/otea/`, `/var/lib/otea/`,
  `/var/log/otea/`, `/run/otea/`, binaries under `/usr/bin` or `/usr/sbin`.
- Distribution as native packages (`.deb` first, `.rpm` later) signed with a
  project key, from a signed repository. Uninstall removes everything except
  data, which a purge removes.
- Reproducible builds: pinned toolchain, committed `Cargo.lock`, documented
  build environment, so a third party can rebuild and compare hashes.
- An SBOM in CycloneDX format is published with every release.
- Dependencies are checked in CI (`cargo-deny`, `cargo-audit`).
- Everything the agent sends to a central is documented (see ADR-0004).

## Consequences

- Operators and reviewers can audit the binary against the source.
- An attacker can also study the agent; security relies on design, not secrecy.
- Release engineering has real cost: key management, a reproducibility check
  in CI, repository hosting.
- Timing: CI dependency checks and plain paths apply from Phase 1; a locally
  signed `.deb` from Phase 1.5; public signed repository, reproducibility
  verification and SBOM by Phase 5 at the latest.
- The signing key must be kept offline or in a hardware token; its handling
  needs a short runbook before the first public release.

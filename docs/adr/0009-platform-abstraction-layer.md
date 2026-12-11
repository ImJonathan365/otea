# ADR-0009: Platform abstraction layer; Debian implemented first

- Status: Accepted
- Date: 2026-11-13

## Context

The first target is Debian 13 on x86_64. RHEL and its derivatives are the next
goal and differ in log sources, firewall front end, mandatory access control,
packaging, package inventory and security advisory feeds. Retrofitting an
abstraction after distro assumptions spread through the code is expensive.

## Decision

- All distro-specific knowledge lives in the crate `otea-platform`, behind a
  `Platform` trait (contract in `platform-support.md`).
- Feature crates receive specs from the platform (for example a `LogSourceSpec`)
  and contain no distro names, no hardcoded system paths and no `os-release`
  parsing.
- The platform is detected at runtime from `/etc/os-release`. All platforms are
  compiled in; there are no per-distro build flags outside the platform crate.
- Only Debian is implemented now. The RHEL family exists as a stub that returns
  an explicit unsupported error.
- On an unsupported platform Otea refuses to run in enforce mode.

## Consequences

- Adding a distro is a contained task with a checklist.
- One binary per architecture serves every supported distro.
- Risk of designing the abstraction wrong with a single implementation: the
  trait is kept small, and it is expected to be revised when RHEL is implemented.
- A little indirection in Phase 1 that a Debian-only tool would not need.
- Kernel differences are handled by feature probing, not by distro or version
  checks, and are outside this trait.

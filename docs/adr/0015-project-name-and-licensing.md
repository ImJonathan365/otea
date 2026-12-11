# ADR-0015: Project name and licensing

- Status: Accepted
- Date: 2026-11-15

## Context

The project was started under a working name, and licensing was left
undefined ("out of scope until Phase 5" in the old vision). The
project is now an open source project meant for real use, not a portfolio
piece, so the name and the licenses must be fixed before the first commit.
Two forces pull in different directions: the agent needs the widest possible
adoption, and the central must not be turned into a closed hosted service by a
third party that gives nothing back.

## Decision

- The project is named **Otea**, an acronym of *Observe, Trace, Explain, Act*.
  In Spanish, "otear" means to watch the horizon from a high place.
- Binary and path names follow the name: daemon `otead`, CLI `otea`, central
  `otea-server`, crates `otea-*`, paths `/etc/otea/`, `/var/lib/otea/`,
  `/run/otea/`, user and group `otea`, nftables table `inet otea`.

| Component | License | Reason |
|-----------|---------|--------|
| `otead`, the `otea` CLI and every library crate | Apache-2.0 | Maximum adoption; explicit patent grant |
| `otea-server` and the dashboard | AGPL-3.0 | Nobody can offer the central as a closed service without returning improvements |

- Library crates that the central also uses (for example `otea-core`,
  `otea-protocol`, `otea-api-types`, `otea-store`) stay under Apache-2.0.
- Each crate declares its license in `Cargo.toml` and the repository carries
  both license texts (see `workflow.md`).
- `cargo-deny` verifies in CI that every dependency license is compatible with
  the license of the crate that uses it.

## Consequences

- The agent can be embedded, packaged and redistributed with few constraints.
- The AGPL-3.0 components may depend on Apache-2.0 crates; the reverse is not
  allowed. No Apache-2.0 crate may depend on `otea-server` or dashboard code.
- The dashboard is embedded in `otead` for single-server mode (ADR-0011). An
  Apache-2.0 binary that embeds AGPL-3.0 assets is distributed under the terms
  of both; the packaging consequence is an open point (see below).
- The rename is mechanical in all earlier ADRs; their decisions are unchanged.

Open point:

- How the single-server dashboard embedded in `otead` is licensed and packaged:
  as a Cargo feature that produces a combined-work build, or as a separate
  package. To be decided before Phase 6.

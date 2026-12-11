# ADR-0019: Central and hosted offering principles

- Status: Accepted
- Date: 2026-11-15
- Amends: ADR-0003 (reaffirms it for every central, including a hosted one)

## Context

The old vision described an "open core" model: open agent and self-hosted
central, with a hosted multi-tenant central as the paid offering. Open core
creates pressure to hold security features back for the paid tier, which
contradicts the purpose of the project. The central and its own dashboard are
kept; the model around them is replaced.

## Decision

1. Every security capability is available in the self-hosted version. The
   hosted offering charges for operation only: hosting, backups, updates.
2. No telemetry by default. One document lists exactly what leaves a host and
   under which setting.
3. Full export in OCSF (ADR-0018), and migration from hosted to self-hosted
   without friction.
4. No central, including one operated by the author, can execute commands on
   agents. ADR-0003 stands unchanged: remote actions are a closed, signed,
   expiring set, accepted per agent by local configuration.

The term "open core" is no longer used. Licenses are defined in ADR-0015.

## Consequences

- There is no feature gate between self-hosted and hosted; the same
  `otea-server` code runs both, differing by configuration (tenancy).
- Revenue of a hosted offering, if it ever exists (Phase 7, conditional),
  comes from operations, not from features.
- The "what leaves the host" document becomes a maintained deliverable; a
  change that sends a new field must update it in the same pull request.
- Export and import paths must be tested, since migration is a promise.
- A compromised or malicious hosted central is bounded exactly like a
  self-hosted one (T-CENT-1).

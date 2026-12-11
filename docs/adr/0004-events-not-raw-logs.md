# ADR-0004: Agents send events, not raw logs; masking on the agent

- Status: Accepted
- Date: 2026-11-13

## Context

Raw logs contain personal and business data: user names, URLs with tokens,
internal paths. Shipping them to a central, especially a hosted one, creates a
privacy liability and a richer target, and is not needed for detection, which
happens on the agent.

## Decision

- Detection runs on the agent. Only normalized `Event` values, alerts and action
  records leave the host. Raw log lines are never transmitted and never stored.
- Events carry typed fields with a fixed, documented schema per event kind.
- The agent can mask configured fields before storage or before transmission:
  drop, truncate, or replace with a keyed hash so equal values still correlate.

```toml
[privacy]
mask_usernames = "hash"      # "none" | "hash" | "drop"
mask_url_query = "drop"      # query strings are dropped by default
```

- The same masking applies before any data is sent to an LLM provider.
- The set of fields each event kind sends is documented for operators.

## Consequences

- The central holds less sensitive data; a breach there exposes less.
- Bandwidth and central storage stay small.
- Forensic detail is limited to what events capture; investigators go to the
  host for raw logs. This is intended.
- Each new event kind needs a deliberate decision about which fields it carries.
- Hashed fields need a per-installation key so hashes cannot be compared across
  tenants or reversed with precomputed tables.
- Source IP addresses are central to the product and are sent unmasked by
  default; this must be stated clearly in the privacy documentation.

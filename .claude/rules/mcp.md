---
paths:
  - "crates/otea-mcp/**"
  - "crates/otea-api-types/**"
---

# AI interface rules (Phase 3)

- Treat the AI client exactly like a compromised central (ADR-0020). Only the
  Read, Hunt and Propose layers exist; nothing from the "Never" row may be
  added, even behind a flag.
- Tool names and descriptions are static strings in the binary. Never build
  them from event content or config.
- Responses return structured fields first. Raw untrusted text only on
  explicit request, inside the envelope, truncated and sanitized (ADR-0021).
- Every result carries the provenance of its fields and the event ids it is
  based on.
- Verdicts are annotations: they never delete, hide or lower the severity of
  anything.
- Proposals go through the responder policy and require human approval by
  default; they are rate limited.
- Every call (tool, parameters, summarized result, client) is recorded as an
  event in the chain.
- Queries are bounded in time, result size and rate; never a shell or free SQL.
- Transport is the local Unix socket by default. Adding a tool needs a
  `docs/security-model.md` update and `security-auditor` review; adding a
  Propose tool needs an ADR.

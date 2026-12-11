# ADR-0017: Declarative detection rules

- Status: Accepted
- Date: 2026-11-15
- Amends: ADR-0010 (crate list: `analyst` removed, `rules` and others added)

## Context

Detections written as Rust code inside the privileged daemon can only be
contributed by people able to review and change that code, and every new
detection enlarges the trusted core. Correlation across events was planned as a
separate analyst crate with LLM explanations (old Phase 4). Detections also
need to be testable and traceable to a common vocabulary of attacker behavior.

## Decision

- Detections are rules in data files (YAML, inspired by Sigma) evaluated by an
  engine written in Rust in the crate `otea-rules`. Rules cannot execute code
  or commands; the format has no construct for it.
- Every rule declares:

| Field | Content |
|-------|---------|
| `id` | Stable identifier, for example `exec.from_tmp` |
| `description` | What the rule detects, for humans |
| `severity` | `Info`, `Warning` or `Critical` |
| `attack` | MITRE ATT&CK technique id |
| `condition` | Match on typed event fields, including time windows and sequences for correlation |
| `action` | Suggested response, or none. Only actions the responder already supports |
| `tests` | Events that must trigger the rule and events that must not |

- Correlation (sequences and windows across events) is part of the rule
  language and lives in `otea-rules`. The crate `analyst` listed in ADR-0010 is
  removed; LLM explanations are replaced by the MCP interface (ADR-0020).
- Bundled rules ship in the repository directory `rules/` with their test
  cases and are verified in CI (`otea rules test`). Simulated detection
  scenarios are replayed in CI.
- Operator rules are loaded from the root-owned directory `/etc/otea/rules.d/`.
  A rule file that is group- or world-writable is rejected.
- `otea rules check` validates rule files; `otea rules test` runs their test
  cases. A rule with a failing test case fails the command.
- Rule evaluation is bounded: limits on state per rule, window length, number
  of rules and evaluation cost (T-RULE in `security-model.md`).
- The suggested action of a rule always passes through the responder policy
  (allowlist, mode, caps, expiry). A rule cannot bypass it.

## Consequences

- The community can contribute detections without touching the privileged core.
- Every rule is mapped to ATT&CK and has executable tests, so coverage can be
  listed and regressions are caught in CI.
- The rule language becomes a compatibility contract: it needs a version field
  and a migration note on change.
- A YAML parser enters the trusted core as a parser of operator-supplied
  input; it needs a fuzz target (see `tech-stack.md` for the library choice).
- Rules are data, but a badly written rule can still be expensive or noisy;
  validation and evaluation limits are mandatory.
- The exact syntax of conditions, sequences and windows is an open decision
  (`architecture.md`).

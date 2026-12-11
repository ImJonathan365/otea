---
paths:
  - "rules/**"
  - "crates/otea-rules/**"
---

# Detection rule rules

- Format per ADR-0017. Every file declares `version: 1`. Rules are data: no
  field may execute code or commands.
- Each rule has a unique id (`<area>.<name>`, for example `exec.from_tmp`), a
  description, a severity, one ATT&CK technique id and a suggested action.
- Each rule has at least one test case that must trigger it and one that must
  not. The negative case covers the most likely legitimate look-alike.
- Prefer conditions on `trusted` fields (real paths, UIDs, PIDs). A condition
  on `untrusted` text alone is not enough to raise an alert.
- Phase 1 supports single-event matches and sliding-window thresholds. The
  `sequence` field is reserved until Phase 3.
- No bundled rule suggests `block_ip` without an author decision in the docs.
- Platform values (web server accounts, privilege brokers) come from
  `otea-platform`, never hardcoded in a rule.
- After any change: `cargo run -p otea -- rules check rules/` and
  `... rules test rules/` pass, and the `detection-engineer` reviews it.
- Engine changes (state, windows, evaluation limits) also need the
  `security-auditor` (T-RULE threats).

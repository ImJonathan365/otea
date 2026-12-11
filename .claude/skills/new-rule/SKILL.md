---
name: new-rule
description: Add or change a bundled Otea detection rule in rules/ with its ATT&CK mapping and test cases. Use when a task adds a detection, changes a rule's condition, severity or suggested action, or when the author asks for a new rule.
---

# Add or change a detection rule

1. Read ADR-0017, the rule syntax section of `docs/architecture.md`,
   `.claude/rules/detection-rules.md`, and the bundled-rule table in the
   current phase file.
2. Confirm the rule belongs to the current phase. If it needs `sequence`,
   `block_ip` or a probe that does not exist yet, stop and tell the author.
3. Write the rule in `rules/<area>.yaml` with `version: 1`: id
   (`<area>.<name>`), description, severity, one ATT&CK technique, condition
   on `trusted` fields where possible, suggested action.
4. Add test cases in the same file: at least one event that must trigger it
   and one that must not. The negative case is the most likely legitimate
   look-alike on a Debian server.
5. Platform values come from `otea-platform`; add a parameter there instead of
   hardcoding a path or account.
6. Run `cargo run -p otea -- rules check rules/` and
   `cargo run -p otea -- rules test rules/`. Show the output.
7. Update the bundled-rule table in the phase file if the rule is new or its
   severity, technique or action changed.
8. Request the `detection-engineer` review; fix findings until PASS.
9. In the progress entry, note the false-positive and evasion limits the
   reviewer accepted.

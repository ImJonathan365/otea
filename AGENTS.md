# Instructions for AI coding agents

This repository's working rules live in `CLAUDE.md` and in the path-specific
files under `.claude/rules/`. Read `CLAUDE.md` first, then the rule files whose
`paths` match the files you change. Procedures for tasks are in
`.claude/skills/*/SKILL.md` and reviewer and decision roles in
`.claude/agents/*.md`. Follow the decision tiers in `CLAUDE.md`.

The hooks in `.claude/hooks/` only run in Claude Code. Agents using other tools
must follow the same limits by hand: no `sudo`, no firewall or eBPF commands,
no commits to `main` or `dev`, no edits to accepted ADRs. Read
`.otea-work/handoff.md` if it exists, keep scratch files in `.otea-work/tmp/`,
and record any other file you create in `.otea-work/created-files.log`.

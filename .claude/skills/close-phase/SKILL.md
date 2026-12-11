---
name: close-phase
description: Prepare the closing of an Otea phase - acceptance evidence, open decisions, release notes and the next phase file.
disable-model-invocation: true
---

# Close a phase

Run only when the author invokes it. Follow `docs/workflow.md` section 9.

1. Check `docs/progress.md`: every task of the phase is `done` and every
   acceptance criterion has a status and evidence. List missing ones and stop
   if any.
2. Criteria that need the test laptop (eBPF probes, nftables, Secure Boot and
   lockdown, packaging) are verified by the author. Prepare a checklist with
   the exact commands from the phase file's "How to test" section and ask for
   the results; never run them.
3. Confirm the long fuzz runs required at phase close (for Phase 1, AC-1.24)
   and the detection tests on all bundled rules.
4. Ask the `tech-lead` for a whole-phase review (`git diff main...dev`), the
   `security-auditor` for all trust-boundary code changed in the phase, and the
   `detection-engineer` for all bundled rules.
5. Resolve or explicitly move each item in the phase's "Open decisions" to a
   later phase file, with the author, giving a recommendation for each.
6. Draft release notes for the tag in `roadmap.md` (features, known limits,
   measured performance) and show them to the author.
7. Draft the next `docs/phases/phase-<n>.md` with the same structure as the
   current one (numbered FR, NFR, AC, out of scope, how to test, open
   decisions). It must be reviewed before implementation starts.
8. The author merges `dev` into `main` and creates the tag. Update the phase
   status tables in `progress.md` and `roadmap.md` afterwards.

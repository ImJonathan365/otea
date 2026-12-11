---
name: handoff
description: Save the state of the current Otea task so a fresh session can continue it. Use when the context check hook says the session is heavy, before a long pause, or when the author asks to switch sessions.
---

# Hand off to a new session

1. Finish or roll back the step in progress. Never hand off in the middle of an
   edit that leaves the build broken without saying so.
2. Commit the work done so far on the task branch with a `wip:` prefix if it
   builds; otherwise leave it uncommitted and say so in the handoff.
3. Overwrite `.otea-work/handoff.md` with at most 25 lines, in English:

   ```
   # Handoff YYYY-MM-DD HH:MM
   Task: <number and title>   Branch: <branch>   Ids: FR-x.y, AC-x.y
   Done: <what is finished, with file paths>
   In progress: <what was being done and the exact next step>
   Reviews: <reviewer: verdict, open findings by number>
   Decisions: see .otea-work/decisions/<branch>.md
   Build state: <fmt/clippy/test result, or "broken: reason">
   Waiting on the author: <questions or privileged tests, or "nothing">
   Files to read first: <3 to 6 paths>
   ```

4. Do not copy diffs, logs or long outputs into the handoff; point to files.
5. Tell the author, in Spanish and in two lines, that the handoff is saved and
   that they can start a new session (or run `/clear`) and say "continúa".
6. A new session that finds a handoff reads it, confirms the branch, and
   deletes `.otea-work/handoff.md` once the task is closed.

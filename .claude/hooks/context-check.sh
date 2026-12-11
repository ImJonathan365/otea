#!/usr/bin/env bash
# UserPromptSubmit: warns when the session transcript is large, so the
# implementer writes a handoff and the author starts a fresh session.
# The transcript size is an approximation of context use, not an exact count.
set -u
source "$(dirname "$0")/lib.sh"

input="$(cat)"
transcript="$(json_field "$input" '.transcript_path')"
[ -n "$transcript" ] && [ -f "$transcript" ] || exit 0

warn_kb="${OTEA_CONTEXT_WARN_KB:-600}"
stop_kb="${OTEA_CONTEXT_STOP_KB:-1000}"
size_kb=$(( $(wc -c < "$transcript") / 1024 ))

if [ "$size_kb" -ge "$stop_kb" ]; then
  echo "Context check: the session is heavy (${size_kb} KB transcript). Finish the current step, run the handoff skill now, and tell the author to start a new session."
elif [ "$size_kb" -ge "$warn_kb" ]; then
  echo "Context check: the session is getting heavy (${size_kb} KB transcript). Delegate wide reading to subagents, and plan to run the handoff skill at the next natural stop."
fi
exit 0

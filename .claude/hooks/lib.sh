#!/usr/bin/env bash
# Shared helpers for Otea hooks. Hooks receive JSON on stdin.

# Print a field of the hook input. Uses jq, then python3, then a raw fallback.
json_field() {
  local input="$1" path="$2"
  if command -v jq >/dev/null 2>&1; then
    printf '%s' "$input" | jq -r "$path // empty"
  elif command -v python3 >/dev/null 2>&1; then
    printf '%s' "$input" | python3 -c '
import json, sys
data = json.load(sys.stdin)
for key in sys.argv[1].lstrip(".").split("."):
    data = data.get(key, "") if isinstance(data, dict) else ""
print(data if isinstance(data, str) else "")
' "$path"
  else
    # Raw fallback: matching against the whole input is stricter, never looser.
    printf '%s' "$input"
  fi
}

block() {
  echo "Blocked by Otea hook: $1" >&2
  exit 2
}

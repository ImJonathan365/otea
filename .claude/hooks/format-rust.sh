#!/usr/bin/env bash
# PostToolUse (Edit|Write): formats edited Rust files. Never blocks.
set -u
source "$(dirname "$0")/lib.sh"

input="$(cat)"
path="$(json_field "$input" '.tool_input.file_path')"

case "$path" in
  *.rs)
    if command -v rustfmt >/dev/null 2>&1 && [ -f "$path" ]; then
      rustfmt --edition 2024 --quiet "$path" 2>/dev/null || true
    fi ;;
esac

exit 0

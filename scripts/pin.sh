#!/usr/bin/env bash
# pin.sh <key>: prints the top-level pin <key> of versions.yml, written bare or in double quotes. Not a YAML parser:
# a key that is missing or repeated, or a value of any other shape (comment, mapping, single quotes), exits 1.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: pin.sh <key>" >&2; exit 2; }
key="$1"
[[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "pin.sh: not a pin key: $key" >&2; exit 2; }
file="$(cd "$(dirname "$0")/.." && pwd)/versions.yml"
[ -r "$file" ] || { echo "pin.sh: cannot read $file" >&2; exit 1; }
quoted='^ "([^"\\]+)"$'
bare='^ ([A-Za-z0-9][A-Za-z0-9._+~/@:-]*)$'
found=0 value=""
while IFS= read -r line || [ -n "$line" ]; do
  [[ "$line" == "$key:"* ]] || continue
  found=$((found + 1))
  rest="${line#"$key:"}"
  if [[ "$rest" =~ $quoted ]] || [[ "$rest" =~ $bare ]]; then
    value="${BASH_REMATCH[1]}"
  else
    echo "pin.sh: $key in versions.yml is not one bare or double-quoted value" >&2; exit 1
  fi
done < "$file"
[ "$found" -eq 1 ] || { echo "pin.sh: $key is in versions.yml $found times, want 1" >&2; exit 1; }
printf '%s\n' "$value"

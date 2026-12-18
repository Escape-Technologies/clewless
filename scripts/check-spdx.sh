#!/bin/sh
# Every tracked Go file starts with the SPDX license identifier, then a blank
# line, so the identifier stays above the package comment.
# Usage: scripts/check-spdx.sh
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

marker='// SPDX-License-Identifier: MIT'
fail=0
# The enumeration is exactly the tracked Go files.
files=$(git ls-files '*.go')
if [ -z "$files" ]; then
  echo "check-spdx: git ls-files '*.go' listed nothing" >&2
  exit 1
fi
for file in $files; do
  line1=$(sed -n '1p' "$file")
  line2=$(sed -n '2p' "$file")
  if [ "$line1" != "$marker" ] || [ -n "$line2" ]; then
    echo "$file" >&2
    fail=1
  fi
done
if [ "$fail" -ne 0 ]; then
  echo "check-spdx: the files above do not start with $marker and a blank line" >&2
  exit 1
fi
echo "check-spdx: ok"

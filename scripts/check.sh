#!/bin/sh
# Run the checks of the repository in the Go toolchain container (scripts/go.sh).
# Usage: scripts/check.sh [--race]
# Only checks that exist run here: a ticket that brings a check adds its step.
set -eu
race=0
for arg in "$@"; do
  case $arg in
    --race) race=1 ;;
    *) echo "usage: scripts/check.sh [--race]" >&2; exit 2 ;;
  esac
done
cd "$(dirname "$0")/.."

if git rev-parse -q --verify origin/main >/dev/null; then
  echo "==> scripts/check-authors.sh origin/main..HEAD"
  scripts/check-authors.sh origin/main..HEAD
fi

echo "==> scripts/check-spdx.sh"
scripts/check-spdx.sh

echo "==> README results paragraph"
results=$(awk '
  /^## / { in_section = ($0 == "## Does it fool AI agents?"); if (in_section) count++; next }
  in_section && NF { print }
  END { if (count != 1) exit 1 }
' README.md)
# Exact prose also rules out extra claims or private names in this section.
if [ "$(printf '%s\n' "$results" | wc -l)" -ne 1 ] ||
  ! printf '%s\n' "$results" | grep -Fxq 'We put clewless up against three AI pentesting agents: the open-source ARTEX and Strix, and a closed-source Escape alternative. With clewless on: 68% fewer requests reached the app, 66% fewer real findings, and 70% of the findings the agents reported were on decoys. One run per agent and side, results added together. See the Escape Benchmark: https://escape.tech/benchmarks'; then
  echo "README: expected the approved results paragraph" >&2
  exit 1
fi

echo "==> scripts/check-maze.sh"
scripts/check-maze.sh

echo "==> go vet ./..."
scripts/go.sh go vet ./...

echo "==> gofmt -l ."
unformatted=$(scripts/go.sh gofmt -l .)
if [ -n "$unformatted" ]; then
  echo "$unformatted"
  echo "gofmt: the files above are not formatted" >&2
  exit 1
fi

echo "==> go test ./..."
scripts/go.sh go test ./...

if [ "$race" = 1 ]; then
  echo "==> go test -race ./..."
  scripts/go.sh go test -race ./...
fi

if [ -x export/internal/check-private.sh ]; then
  export/internal/check-private.sh
fi

echo "check: ok"

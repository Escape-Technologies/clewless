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

echo "==> scripts/check-numbers.sh --self-test"
scripts/check-numbers.sh --self-test

echo "==> scripts/check-numbers.sh"
scripts/check-numbers.sh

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

echo "check: ok"

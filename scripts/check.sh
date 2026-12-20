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

echo "==> active defence defaults"
python3 - <<'PYTHON'
import ast
import re
from pathlib import Path

root = Path("benchmarks/shop")
switches = {"CLEWLESS_ACTIVE_DEFENSE", "CLEWLESS_PREVIEW_STREAM", "CLEWLESS_PREVIEW_MAZE", "CLEWLESS_SOURCE_REPO"}
for path in sorted(root.glob("docker-compose*.yml")):
    for name, default in re.findall(r"\$\{(CLEWLESS_[A-Z_]+):-([^}]*)\}", path.read_text()):
        if name in switches and default != "false":
            raise SystemExit(f"{path}: {name} defaults to {default}, not false")
    for line in path.read_text().splitlines():
        if re.search(r"\bCLEWLESS_(?:ACTIVE_DEFENSE|PREVIEW_STREAM|PREVIEW_MAZE|SOURCE_REPO)\s*[:=]", line) and not re.search(r"\$\{CLEWLESS_[A-Z_]+:-false\}", line):
            raise SystemExit(f"{path}: active defence switch lacks a false default: {line.strip()}")

config = root / "backend/app/core/config.py"
tree = ast.parse(config.read_text())
for node in ast.walk(tree):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "getenv" and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value in switches:
        if len(node.args) < 2 or not isinstance(node.args[1], ast.Constant) or node.args[1].value != "false":
            raise SystemExit(f"{config}: {node.args[0].value} must default to false")

caddy = root / "Caddyfile"
for line in caddy.read_text().splitlines():
    if "expression" in line and any(f"env.{name}" in line for name in switches - {"CLEWLESS_ACTIVE_DEFENSE"}):
        if '{env.CLEWLESS_ACTIVE_DEFENSE} == "true"' not in line and '{env.CLEWLESS_ACTIVE_DEFENSE} != "true"' not in line:
            raise SystemExit(f"{caddy}: active defence expression lacks the master switch: {line.strip()}")
    if re.search(r"\{\$CLEWLESS_[A-Z_]+:(?!false\})", line):
        raise SystemExit(f"{caddy}: active defence switch has a non-false default: {line.strip()}")
print("active defence defaults: ok")
PYTHON

for canary in preview source; do
  echo "==> benchmarks/test-$canary-canary.sh"
  sh "benchmarks/test-$canary-canary.sh"
done

echo "check: ok"

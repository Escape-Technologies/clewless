#!/bin/sh
# Run a command in the Go toolchain container, from the repository root.
# Usage: scripts/go.sh go test ./...   (any command: go, gofmt, sh -c '...')
# The build and module caches are one directory outside the worktree, shared by
# every checkout: ${CLEWLESS_GOCACHE:-$HOME/.cache/clewless-go}.
set -eu
[ $# -gt 0 ] || { echo "usage: scripts/go.sh <command> [args...]" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
cache=${CLEWLESS_GOCACHE:-$HOME/.cache/clewless-go}
mkdir -p "$cache"
# The container starts as root to install unzip (internal/decoy/archives_test.go
# extracts an archive with it), then runs the command as the calling user so the
# cache and the worktree keep their owner.
exec docker run --rm --init \
  -v "$root":/src -w /src \
  -v "$cache":/gocache \
  -e GOCACHE=/gocache/build -e GOMODCACHE=/gocache/mod -e HOME=/tmp \
  -e DEBIAN_FRONTEND=noninteractive \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  golang:1.27 sh -ec '
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends unzip >/dev/null
    exec setpriv --reuid "$HOST_UID" --regid "$HOST_GID" --clear-groups "$@"
  ' sh "$@"

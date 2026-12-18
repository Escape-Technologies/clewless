#!/bin/sh
# Enable the hooks of scripts/hooks in this clone and its worktrees.
# Usage: scripts/hooks/install.sh
set -eu
cd "$(dirname "$0")/../.."
git config core.hooksPath scripts/hooks

#!/bin/sh
# Run the Example Shop partner maze alone, for clewless -maze.
# Usage: scripts/run-maze.sh [host:port]   (default 127.0.0.1:8200)
# Tuning goes through the maze's own env vars, e.g. MAZE_ZERO_DELAY=false to turn the tarpit on.
set -eu
cd "$(dirname "$0")"
exec uv run --no-project --with fastapi --with uvicorn --with fonttools python maze_standalone.py "$@"

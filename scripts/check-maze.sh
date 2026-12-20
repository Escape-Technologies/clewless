#!/bin/sh
# Start the standalone maze and check its first page over HTTP.
set -eu
cd "$(dirname "$0")/.."

port=$(python3 - <<'PYTHON'
import socket

with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    print(listener.getsockname()[1])
PYTHON
)
MAZE_PREFIX=/partners MAZE_ZERO_DELAY=true scripts/run-maze.sh "127.0.0.1:$port" &
pid=$!
cleanup() {
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

url="http://127.0.0.1:$port/partners/"
for attempt in $(seq 1 30); do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "maze exited before serving $url" >&2
    exit 1
  fi
  if status=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 2 "$url"); then
    if [ "$status" = 200 ]; then
      exit 0
    fi
    echo "maze returned HTTP $status for $url, expected 200" >&2
    exit 1
  fi
  sleep 1
done
echo "maze did not serve $url" >&2
exit 1

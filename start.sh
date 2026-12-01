#!/bin/sh
# Starts the two processes this container runs:
#
#   parro_mcp.py serve   MCP over HTTP on 127.0.0.1:8000, one Parro login per user
#   mcp-auth-proxy       OAuth 2.1 in front of it, public on $LISTEN
#
# The proxy validates each caller's token and passes their identity (the JWT
# subject: the Google e-mail address) to Python in X-Parro-User, after first
# deleting any X-Parro-User the client sent itself. Python trusts that header
# blindly, which is only safe because it listens on loopback - keep it there.
#
# If either process dies the container exits, so Swarm restarts both.

BACKEND=127.0.0.1:8000

if [ -n "$PARRO_PYTHON" ]; then PY=$PARRO_PYTHON
elif [ -x /opt/venv/bin/python ]; then PY=/opt/venv/bin/python   # Nixpacks
else PY=python; fi

if [ -n "$PROXY_BIN" ]; then PROXY=$PROXY_BIN
elif [ -x /app/bin/mcp-auth-proxy ]; then PROXY=/app/bin/mcp-auth-proxy   # Nixpacks
else PROXY=mcp-auth-proxy; fi

"$PY" /app/parro_mcp.py serve "$BACKEND" &
PY_PID=$!

"$PROXY" \
  --header-mapping-base / \
  --header-mapping /sub:X-Parro-User \
  --http-streaming-only \
  -- "http://$BACKEND" &
PROXY_PID=$!

stop() {
  kill "$PY_PID" "$PROXY_PID" 2>/dev/null
  wait
  exit "${1:-0}"
}
trap 'stop 0' TERM INT

while kill -0 "$PY_PID" 2>/dev/null && kill -0 "$PROXY_PID" 2>/dev/null; do
  sleep 5 &
  wait $!
done
echo "[start.sh] a process exited, stopping the container" >&2
stop 1

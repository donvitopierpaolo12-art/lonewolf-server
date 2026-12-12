#!/usr/bin/env bash
# Helper locale di test: avvia LONEWOLF SERVER su una porta di test,
# attende /api/status, esegue un comando, poi arresta il server.
# Uso: run_server_test.sh <port> <data_dir> <comando...>
set -u
PORT="${1:-3170}"; DATA_DIR="${2:-/tmp/lw-test}"; shift 2
cd "$(dirname "$0")/.." || exit 1
ADMIN_TOKEN=lw-admin-TEST PORT="$PORT" DATA_DIR="$DATA_DIR" node server.js > "/tmp/lw-server-$PORT.log" 2>&1 &
SERVER_PID=$!
node tests/wait_for_server.js "http://127.0.0.1:$PORT/api/status" 30000
RC=1
if [ -n "${1:-}" ]; then "$@"; RC=$?; fi
kill "$SERVER_PID" 2>/dev/null
wait "$SERVER_PID" 2>/dev/null
exit $RC

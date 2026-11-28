#!/bin/sh
set -eu
port=$(node /app/dist/index.cjs --container-port)
exec wget -q -T 3 -O /dev/null "http://127.0.0.1:$port/healthz"

#!/bin/sh
set -eu
port=$(/app/push-gateway port)
exec wget -qO /dev/null "http://127.0.0.1:$port/health"

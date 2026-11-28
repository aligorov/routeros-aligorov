#!/bin/sh
set -eu
umask 077

data=/var/lib/openchat
node=/app/openchat-node

if [ "$(id -u)" = 0 ]; then
    # RouterOS may mount a fresh data volume owned by root.
    mkdir -p "$data"
    chown openchat:openchat "$data"
    chmod 700 "$data"
    exec su-exec openchat "$0" "$@"
fi

if [ "$#" -gt 0 ]; then
    exec "$node" "$@"
fi

if [ ! -s "$data/node_config.db" ]; then
    echo "Waiting for the SQLite profile. In the container shell run: su-exec openchat /app/openchat-node configure -dir /var/lib/openchat <settings>" >&2
    trap 'exit 0' TERM INT
    # configure creates the DB before committing the profile. Wait for the commit.
    until "$node" run -dir "$data" -check-config >/dev/null 2>&1; do
        sleep 2
    done
fi

exec "$node" run -dir "$data"

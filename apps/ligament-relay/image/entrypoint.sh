#!/bin/sh
set -eu
umask 077
mkdir -p /app/config /app/data /app/keys /app/certs
chown -R relay:relay /app/data /app/keys /app/certs
chmod 700 /app/data /app/keys
exec python3 /usr/local/bin/relay-profile

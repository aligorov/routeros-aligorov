#!/bin/sh
set -eu
umask 077
data=/var/lib/openchat-push
mkdir -p "$data" /app/keys
chown openchat:openchat "$data"
chmod 700 "$data"

# The importer needs legacy credentials on first boot, including protected
# files from an existing installation. Service processes start with a clean environment.
/app/push-gateway init
chown openchat:openchat "$data/gateway-settings.db"
chmod 600 "$data/gateway-settings.db"
exec env -i PATH=/usr/bin:/bin /sbin/su-exec openchat /app/push-gateway run

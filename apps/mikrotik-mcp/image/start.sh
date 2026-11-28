#!/bin/sh
set -eu
umask 077
if ! node /app/dist/index.cjs --container-ready; then
    # Only this short-lived importer receives the legacy RouterOS environment.
    had_token=false
    [ ! -e /app/data/.bearer_token ] || had_token=true
    /entrypoint.sh --container-import
    if [ "$had_token" = false ]; then rm -f /app/data/.bearer_token; fi
fi
exec env -i PATH=/usr/bin:/bin node /app/dist/index.cjs --container-run

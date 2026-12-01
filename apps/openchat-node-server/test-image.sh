#!/bin/sh
# Exercise the packaged entrypoint on a disposable volume, without host ports or network access.
set -eu
image=${1:-openchat-node-server:1.2.1-local}
container=$(docker run --pull never --network none --detach "$image")
trap 'docker rm -f -v "$container" >/dev/null' EXIT
trap 'exit 1' HUP INT TERM
docker exec -i --user openchat "$container" /bin/sh -se <<'CHECK'
set -eu
node=/app/openchat-node
data=/var/lib/openchat
"$node" version | grep -F '1.2.1'
test ! -e "$data/node_config.db"
"$node" configure -dir "$data" -listen '[::]:4433' -advertise node.example:9443 \
    -tls-listen off -reality-listen '[::]:8444' -sni-donor donor.example:443
i=0
until "$node" uri -dir "$data" >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 15 ] || exit 1
    sleep 1
done
"$node" uri -dir "$data" | grep -q 'node.example:9443'
"$node" uri -dir "$data" | grep -q 'reality=8444'
test "$(stat -c %a "$data/node_config.db")" = 600
CHECK
docker restart "$container" >/dev/null
docker exec --user openchat "$container" /app/openchat-node run -dir /var/lib/openchat -check-config
docker exec -i --user openchat "$container" /bin/sh -se <<'CHECK'
set -eu
umask 077
node=/app/openchat-node
data=$(mktemp -d)
for secret in original wrong password; do
    "$node" provision -secret-file "$data/$secret" >/dev/null
done
configure_tg() {
    "$node" configure -dir "$data" -listen 127.0.0.1:0 -advertise listener \
        -tls-listen off -enable-tg-gateway -tg-listen 127.0.0.1:1080 -tg-user fixture \
        -tg-password-file "$data/password" -pin-file "$1" -tg-invitation-file "$data/invitation"
}
start_tg() {
    "$node" run -dir "$data" >/dev/null 2>&1 &
    daemon=$!
    i=0
    until [ -s "$data/invitation" ]; do
        kill -0 "$daemon"
        i=$((i + 1))
        [ "$i" -lt 15 ] || exit 1
        sleep 1
    done
    kill -TERM "$daemon"
    wait "$daemon"
}
configure_tg "$data/original"
start_tg
test -s "$data/openchat.db"
before=$(sha256sum "$data/node_config.db")
if configure_tg "$data/wrong" 2>"$data/import-error"; then
    echo 'Unexpectedly accepted the wrong PIN for an existing gateway database' >&2
    exit 1
fi
grep -q 'cannot unlock the existing gateway database' "$data/import-error"
test "$before" = "$(sha256sum "$data/node_config.db")"
rm "$data/original" "$data/wrong" "$data/password" "$data/invitation"
start_tg
CHECK
echo 'Passed SQLite bootstrap, restart, REALITY-only mode and rejection of an incorrect gateway PIN.'

# Verify private/container IPs are rejected while a valid explicit public host auto-initializes node_config.db.
reject_c=$(docker run --pull never --network none --detach -e OPENCHAT_PUBLIC_HOST=172.18.0.5 "$image")
trap 'docker rm -f -v "$reject_c" >/dev/null 2>&1 || true; docker rm -f -v "$container" >/dev/null 2>&1 || true' EXIT
sleep 2
if docker exec "$reject_c" test -s /var/lib/openchat/node_config.db; then
    echo 'Private IP unexpectedly auto-configured node_config.db' >&2
    exit 1
fi
docker rm -f -v "$reject_c" >/dev/null

auto_c=$(docker run --pull never --network none --detach -e OPENCHAT_PUBLIC_HOST=1.1.1.1 "$image")
trap 'docker rm -f -v "$auto_c" >/dev/null 2>&1 || true; docker rm -f -v "$container" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 15); do
    if docker exec "$auto_c" test -s /var/lib/openchat/node_info.json; then
        break
    fi
    sleep 1
done
docker exec "$auto_c" test -s /var/lib/openchat/node_config.db
docker exec "$auto_c" grep -q '"1.1.1.1:4433"' /var/lib/openchat/node_info.json
docker rm -f -v "$auto_c" >/dev/null

# Verify existing openchat.db + OPENCHAT_TG_ENABLE waits rather than corrupting PIN.
tg_vol="openchat-tg-guard-$$"
docker volume create "$tg_vol" >/dev/null
docker run --rm --pull never -v "$tg_vol:/var/lib/openchat" --entrypoint /bin/sh "$image" -c 'touch /var/lib/openchat/openchat.db && chown 1000:1000 /var/lib/openchat/openchat.db'
guard_c=$(docker run --pull never --network none --detach -v "$tg_vol:/var/lib/openchat" -e OPENCHAT_TG_ENABLE=true -e OPENCHAT_PUBLIC_HOST=1.1.1.1 "$image")
trap 'docker rm -f -v "$guard_c" >/dev/null 2>&1 || true; docker volume rm "$tg_vol" >/dev/null 2>&1 || true; docker rm -f -v "$container" >/dev/null 2>&1 || true' EXIT
sleep 2
if docker exec "$guard_c" test -s /var/lib/openchat/node_config.db; then
    echo 'Existing openchat.db with TG requested unexpectedly bypassed manual configure' >&2
    exit 1
fi
docker rm -f -v "$guard_c" >/dev/null
docker volume rm "$tg_vol" >/dev/null

# Verify a root-owned 0644 restored node_identity.mnemonic is normalized and usable by openchat.
restore_vol="openchat-restore-$$"
docker volume create "$restore_vol" >/dev/null
docker run --rm --pull never -v "$restore_vol:/var/lib/openchat" --entrypoint /bin/sh "$image" -c 'printf "%s\n" "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" > /var/lib/openchat/node_identity.mnemonic && chmod 0644 /var/lib/openchat/node_identity.mnemonic'
restored_c=$(docker run --pull never --network none --detach -v "$restore_vol:/var/lib/openchat" -e OPENCHAT_PUBLIC_HOST=1.1.1.1 "$image")
trap 'docker rm -f -v "$restored_c" >/dev/null 2>&1 || true; docker volume rm "$restore_vol" >/dev/null 2>&1 || true; docker rm -f -v "$container" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 15); do
    if docker exec "$restored_c" test -s /var/lib/openchat/node_info.json; then
        break
    fi
    sleep 1
done
docker exec "$restored_c" test -s /var/lib/openchat/node_info.json
docker rm -f -v "$restored_c" >/dev/null
docker volume rm "$restore_vol" >/dev/null
echo 'Passed automatic SQLite bootstrap, private-IP rejection, TG PIN guard, and root-restored mnemonic.'

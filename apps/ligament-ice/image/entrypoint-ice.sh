#!/bin/sh
set -eu

umask 077
db=/etc/coturn/certs/ice-settings.db
settings() { python3 /usr/local/bin/ice-settings "$db" "$@"; }
settings init ice
unset REALM TURN_USER TURN_PASSWORD TURN_MIN_PORT TURN_MAX_PORT EXTERNAL_IP TZ
DOMAIN=$(settings get REALM)
USER_NAME=$(settings get TURN_USER)
MIN_PORT=$(settings get TURN_MIN_PORT)
MAX_PORT=$(settings get TURN_MAX_PORT)
EXT_IP=$(settings get EXTERNAL_IP)
TZ=$(settings get TZ)
export TZ

mkdir -p /etc/coturn /etc/coturn/certs
if [ ! -f /etc/coturn/turnserver.conf ]; then
    cp /usr/local/share/ligament-ice/turnserver.conf /etc/coturn/turnserver.conf
    echo "[Coturn] Initialized /etc/coturn/turnserver.conf"
fi

RESOLVED_IP=""
case "$EXT_IP" in
    ""|auto|AUTO|YOUR_SERVER_PUBLIC_IPV4|none)
        if command -v detect-external-ip >/dev/null 2>&1; then
            RESOLVED_IP="$(timeout 5 detect-external-ip --ipv4 2>/dev/null || true)"
        fi
        if [ -n "$RESOLVED_IP" ]; then
            echo "[Coturn] Auto-detected external IPv4: $RESOLVED_IP"
        else
            echo "[Coturn] Notice: external IPv4 auto-detection unavailable; starting without --external-ip"
        fi
        ;;
    *)
        RESOLVED_IP="$EXT_IP"
        ;;
esac

CERT_FILE="/etc/coturn/certs/live/$DOMAIN/fullchain.pem"
KEY_FILE="/etc/coturn/certs/live/$DOMAIN/privkey.pem"

# Certbot publishes the marker only after the TLS group can read the pair.
marker="/etc/coturn/certs/.turn-generation-$DOMAIN"
case "$DOMAIN" in
    turn.example.com|example.com|*.example.com|*.local|localhost) ;;
    *)
        echo "[Coturn] Waiting for the certificate for $DOMAIN."
        while [ ! -s "$CERT_FILE" ] || [ ! -s "$KEY_FILE" ] || [ ! -s "$marker" ]; do
            sleep 2
        done ;;
esac

# Coturn supports a precomputed long-term credential as user=name:0xH(A1).
# Keep the credential in a private runtime config rather than the process arguments.
cfg=$(mktemp /tmp/turnserver.XXXXXX)
cat /etc/coturn/turnserver.conf > "$cfg"
digest=$( { printf '%s:%s:' "$USER_NAME" "$DOMAIN"; printf '%s' "$(settings get TURN_PASSWORD)"; } | md5sum | cut -d ' ' -f 1 )
printf '\nuser=%s:0x%s\n' "$USER_NAME" "$digest" >> "$cfg"

set -- turnserver -c "$cfg" --proc-group=turncert \
    --realm="$DOMAIN" \
    --min-port="$MIN_PORT" \
    --max-port="$MAX_PORT"

if [ -n "$RESOLVED_IP" ]; then
    set -- "$@" --external-ip="$RESOLVED_IP"
fi

if [ -f "$CERT_FILE" ] && [ -f "$KEY_FILE" ]; then
    echo "[Coturn] TLS certificates found for $DOMAIN. Starting TURNS TLS (:443, :5349) + STUN/TURN (:3478)..."
    previous=$(cat "$marker")
    # coturn 4.6.2 reloads certificates on SIGUSR2.
    pid=$$
    (
        while sleep 10; do
            current=$(cat "$marker" 2>/dev/null || true)
            if [ -n "$current" ] && [ "$previous" != "$current" ]; then
                kill -USR2 "$pid" || exit
                previous=$current
            fi
        done
    ) &
    exec "$@" \
        --tls-listening-port=443 \
        --listening-port=3478 \
        --alt-tls-listening-port=5349 \
        --cert="$CERT_FILE" \
        --pkey="$KEY_FILE"
else
    echo "[Coturn] Notice: TLS certificates not found for $DOMAIN. Starting plain STUN/TURN (:443 + :3478)..."
    exec "$@" \
        --listening-port=443 \
        --alt-listening-port=3478 \
        --tls-listening-port=0 \
        --alt-tls-listening-port=0
fi

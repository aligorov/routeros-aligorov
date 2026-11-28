#!/bin/sh
set -eu
umask 077
root=/etc/letsencrypt
db=$root/ice-settings.db
python3 /usr/local/bin/ice-settings "$db" init certbot
unset REALM ACME_EMAIL TZ
domain=$(python3 /usr/local/bin/ice-settings "$db" get REALM)
email=$(python3 /usr/local/bin/ice-settings "$db" get ACME_EMAIL)
TZ=$(python3 /usr/local/bin/ice-settings "$db" get TZ)
export TZ

# Repair permissions on keys left by the previous image, including old versions.
secure_archive() {
    if [ -d "$root/archive" ]; then
        find "$root/archive" -type f -name 'privkey*.pem' -exec chmod 600 '{}' ';'
    fi
}
secure_archive
trap 'exit 0' TERM INT
pause() { sleep "$1" & wait $!; }
case "$domain" in
    turn.example.com|example.com|*.example.com|*.local|localhost)
        echo "[Certbot] Set REALM in ice-settings.db to request a certificate."
        while :; do pause 3600; done ;;
esac

live=$root/live/$domain
marker="$root/.turn-generation-$domain"
delay=60
while :; do
    if [ ! -s "$live/fullchain.pem" ] || [ ! -s "$live/privkey.pem" ]; then
        if ! certbot certonly --standalone --non-interactive --agree-tos --no-eff-email \
            --cert-name "$domain" -m "$email" -d "$domain" --preferred-challenges http; then
            echo "[Certbot] First issuance failed. Retrying in ${delay}s." >&2
            pause "$delay"
            delay=$((delay * 2))
            [ "$delay" -le 3600 ] || delay=3600
            continue
        fi
    else
        certbot renew --cert-name "$domain" --quiet || echo "[Certbot] Renewal failed; existing certificate retained." >&2
    fi
    secure_archive
    # Only the active key may be read by the TLS group in the coturn container.
    for dir in "$root/live" "$root/archive" "$live" "$root/archive/$domain"; do
        chgrp 27777 "$dir"
        chmod 710 "$dir"
    done
    chgrp 27777 "$live/privkey.pem" "$live/fullchain.pem"
    chmod 640 "$live/privkey.pem" "$live/fullchain.pem"
    sha256sum "$live/fullchain.pem" | cut -d ' ' -f 1 > "$marker.tmp"
    chmod 644 "$marker.tmp"
    mv -f "$marker.tmp" "$marker"
    delay=60
    pause 43200
done

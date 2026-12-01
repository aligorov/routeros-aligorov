#!/bin/sh
set -eu
umask 077

data=/var/lib/openchat
node=/app/openchat-node

if [ "$(id -u)" = 0 ]; then
    # RouterOS may mount a fresh data volume or restored files owned by root.
    mkdir -p "$data"
    chown openchat:openchat "$data"
    chmod 700 "$data"
    for f in "$data/node_identity.mnemonic" "$data/reality_key.hex" "$data/openchat.db" "$data/openchat.db-wal" "$data/openchat.db-shm" "$data/node_mesh.db" "$data/node_mesh.db-wal" "$data/node_mesh.db-shm" "$data/node_config.db" "$data/node_config.db-wal" "$data/node_config.db-shm" "$data/node_info.json"; do
        if [ -f "$f" ] && [ ! -L "$f" ]; then
            chown openchat:openchat "$f"
            chmod 600 "$f"
        fi
    done
    exec su-exec openchat "$0" "$@"
fi

if [ "$#" -gt 0 ]; then
    exec "$node" "$@"
fi

is_public_ipv4() {
    case "$1" in
        ''|*[!0-9.]*|*..*|.*|*.) return 1 ;;
    esac
    old_ifs=$IFS
    IFS=.
    set -- $1
    IFS=$old_ifs
    [ "$#" -eq 4 ] || return 1
    for oct in "$1" "$2" "$3" "$4"; do
        case "$oct" in
            ''|0?*) return 1 ;;
        esac
        [ "${#oct}" -le 3 ] && [ "$oct" -ge 0 ] 2>/dev/null && [ "$oct" -le 255 ] 2>/dev/null || return 1
    done
    a=$1 b=$2 c=$3
    [ "$a" -eq 0 ] && return 1
    [ "$a" -eq 10 ] && return 1
    [ "$a" -eq 100 ] && [ "$b" -ge 64 ] && [ "$b" -le 127 ] && return 1
    [ "$a" -eq 127 ] && return 1
    [ "$a" -eq 169 ] && [ "$b" -eq 254 ] && return 1
    [ "$a" -eq 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ] && return 1
    [ "$a" -eq 192 ] && [ "$b" -eq 0 ] && [ "$c" -eq 0 ] && return 1
    [ "$a" -eq 192 ] && [ "$b" -eq 0 ] && [ "$c" -eq 2 ] && return 1
    [ "$a" -eq 192 ] && [ "$b" -eq 168 ] && return 1
    [ "$a" -eq 198 ] && [ "$b" -ge 18 ] && [ "$b" -le 19 ] && return 1
    [ "$a" -eq 198 ] && [ "$b" -eq 51 ] && [ "$c" -eq 100 ] && return 1
    [ "$a" -eq 203 ] && [ "$b" -eq 0 ] && [ "$c" -eq 113 ] && return 1
    [ "$a" -ge 224 ] && return 1
    return 0
}

extract_public_host() {
    raw=$1
    [ -n "$raw" ] || return 1
    case "$raw" in
        *[[:space:]]*) return 1 ;;
        \[*\]:*) host=${raw%%\]:*}; host="${host}""]" ;;
        \[*\]) host=$raw ;;
        *:*)
            port=${raw##*:}
            case "$port" in
                ''|*[!0-9]*) return 1 ;;
            esac
            host=${raw%:*}
            ;;
        *) host=$raw ;;
    esac
    case "$host" in
        ''|localhost|*.localhost|*.local|0.0.0.0|::|::1|'['::1']'|'['::']') return 1 ;;
    esac
    case "$host" in
        *'*'*|*/*|*\\*) return 1 ;;
        *.*)
            case "$host" in
                *[!0-9.]*) printf '%s\n' "$host"; return 0 ;;
                *) is_public_ipv4 "$host" && { printf '%s\n' "$host"; return 0; } || return 1 ;;
            esac
            ;;
        \[*\]) printf '%s\n' "$host"; return 0 ;;
        *) return 1 ;;
    esac
}

detect_public_ipv4() {
    for url in https://api.ipify.org https://checkip.amazonaws.com https://ifconfig.me/ip; do
        cand=$(curl -fsSL --max-time 4 "$url" 2>/dev/null | tr -d ' \r\n\t' || true)
        if is_public_ipv4 "$cand"; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

if [ ! -s "$data/node_config.db" ]; then
    tg_requested=0
    case "${OPENCHAT_TG_ENABLE:-}" in
        1|true|TRUE|on|ON|yes|YES) tg_requested=1 ;;
    esac
    if [ -e "$data/openchat.db" ] && [ "$tg_requested" -eq 1 ]; then
        echo "Existing openchat.db with Telegram requested requires manual configure with PIN." >&2
    else
        explicit_host=${OPENCHAT_PUBLIC_HOST:-${OPENCHAT_ADVERTISE:-}}
        if [ -s "$data/node_info.json" ] && [ -z "$explicit_host" ]; then
            "$node" configure -dir "$data" -import-addresses "$data/node_info.json" >/dev/null 2>&1 || true
        fi
        if [ ! -s "$data/node_config.db" ]; then
            pub_host=
            if [ -n "$explicit_host" ]; then
                if ! pub_host=$(extract_public_host "$explicit_host"); then
                    echo "Ignoring non-public OPENCHAT_PUBLIC_HOST/OPENCHAT_ADVERTISE value: $explicit_host" >&2
                    pub_host=
                fi
            else
                pub_host=$(detect_public_ipv4 || true)
            fi
            if [ -n "$pub_host" ]; then
                sni_donor=${OPENCHAT_SNI_DONOR:-yastatic.net:443}
                set -- configure -dir "$data" \
                    -listen '[::]:4433' -advertise "${pub_host}:4433" \
                    -tls-listen '[::]:8443' -tls-advertise "${pub_host}:8443" \
                    -reality-listen '[::]:8444' -sni-donor "$sni_donor"
                case "${OPENCHAT_PUBLIC:-}" in
                    1|true|TRUE|on|ON|yes|YES) set -- "$@" -public ;;
                esac
                "$node" "$@" >/dev/null
                echo "Initialized SQLite profile automatically for ${pub_host}" >&2
            fi
        fi
    fi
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

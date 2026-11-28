#!/usr/bin/env python3
"""Import an existing Relay installation, then serve its YAML ABI from memory."""
import grp
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import sqlite3
import ssl
import sys
import yaml


ROOT = Path("/app")
DB = ROOT / "config/relay-settings.db"


def legacy_token():
    value = os.environ.get("RELAY_API_TOKEN", "auto")
    if value and value != "auto":
        return value
    path = ROOT / "keys/.api_token"
    if path.exists():
        token = path.read_text().strip()
        if not token:
            raise ValueError("legacy API token file is empty")
        return token
    return secrets.token_hex(16)


def enabled(name, default):
    value = os.environ.get(name, str(default)).lower()
    if value not in ("true", "false"):
        raise ValueError(f"{name} must be true or false")
    return value == "true"


def initial_config():
    env = os.environ
    legacy = Path(env.get("CONFIG_PATH", "/app/config/config.yaml"))
    if legacy.exists() and (env.get("CONFIG_MODE") == "file" or not env.get("CONFIG_MODE")):
        config = yaml.safe_load(legacy.read_text())
        if not isinstance(config, dict):
            raise ValueError("legacy config must be a YAML mapping")
        # The upstream parser expands an entire ${VAR} only in these fields.
        for section, key in [("core", "password"), ("core", "token"), ("ldap", "bind_password"),
                             ("radius", "secret"), ("http", "api_token")]:
            value = config.get(section, {}).get(key)
            match = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", value) if isinstance(value, str) else None
            if not match:
                continue
            name = match.group(1)
            if name == "RELAY_API_TOKEN":
                config[section][key] = legacy_token()
            elif name in env:
                config[section][key] = env[name]
            else:
                raise ValueError(f"missing legacy binding for {section}.{key}")
        return config
    val = env.get
    config = {
        "relay": {"id": val("RELAY_ID", "branch-routeros"), "name": val("RELAY_NAME", "RouterOS Branch"),
                  "max_offline_ttl": val("RELAY_MAX_OFFLINE_TTL", "72h")},
        "core": {"url": val("CORE_URL", "https://2fa.example.com"), "password": val("RELAY_CORE_PASSWORD", ""),
                 "insecure_skip_verify": enabled("CORE_INSECURE_SKIP_VERIFY", False),
                 "allow_insecure": enabled("CORE_ALLOW_INSECURE", False)},
        "storage": {"path": "/app/data/relay.db", "key_file": "/app/keys/relay.key"},
        "radius": {"enabled": enabled("RADIUS_ENABLED", True), "listen": ":1812", "secret": val("RELAY_RADIUS_SECRET", ""),
                   "trust_days": int(val("RADIUS_TRUST_DAYS", "7")), "trust_bind_nas": True,
                   "require_message_authenticator": enabled("RADIUS_REQUIRE_MSG_AUTH", True),
                   "verify_nas_ip": enabled("RADIUS_VERIFY_NAS_IP", False)},
        "ldap": {"enabled": enabled("LDAP_ENABLED", True), "url": val("LDAP_URL", "ldaps://dc01.example.local:636"),
                 "base_dn": val("LDAP_BASE_DN", "DC=example,DC=local"), "bind_dn": val("LDAP_BIND_DN", "CN=svc_2fa,OU=Service Accounts,DC=example,DC=local"),
                 "bind_password": val("RELAY_LDAP_PASSWORD", ""), "user_filter": val("LDAP_USER_FILTER", "(sAMAccountName=%s)"),
                 "insecure_skip_verify": enabled("LDAP_INSECURE_SKIP_VERIFY", False)},
        "http": {"listen": ":8082", "api_token": legacy_token(),
                 "tls": {"cert": val("HTTP_TLS_CERT", ""), "key": val("HTTP_TLS_KEY", "")}},
        "discovery": {"enabled": enabled("DISCOVERY_ENABLED", True), "port": int(val("DISCOVERY_PORT", "8082"))},
    }
    host = val("RELAY_HOST_IP")
    if host and host != "auto":
        config["relay"]["host_ip"] = host
    if val("BASTION_ALLOW_CIDRS"):
        config["bastion"] = {"allow_cidrs": [x.strip() for x in env["BASTION_ALLOW_CIDRS"].split(",") if x.strip()]}
    for section, name, filename in [("core", "CORE_CA_FILE", "core-ca.pem"), ("ldap", "LDAP_CA_FILE", "ad-ca.pem")]:
        path = ROOT / "certs" / filename
        if val(name) or path.exists():
            config[section]["ca_file"] = val(name) or str(path)
    return config


def prepare_tls(config):
    tls = config.setdefault("http", {}).setdefault("tls", {})
    cert, key = tls.get("cert"), tls.get("key")
    if not cert and not key:
        default_cert, default_key = ROOT / "certs/relay-cert.pem", ROOT / "certs/relay-key.pem"
        if not (os.path.lexists(default_cert) or os.path.lexists(default_key)):
            return
        cert, key = str(default_cert), str(default_key)
    if not cert or not key or not Path(cert).is_file() or not Path(key).is_file():
        raise ValueError("HTTPS requires both the certificate and the private key")
    # No prompt on an encrypted key. Relay requires a readable matching PEM pair.
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key, password=lambda: "")
    tls.update(cert=cert, key=key)


def load_profile(replacement=None):
    with sqlite3.connect(DB, timeout=15) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL, timezone TEXT NOT NULL)")
        row = db.execute("SELECT config,timezone FROM settings WHERE id=1").fetchone()
        tz = row[1] if row else os.environ.get("TZ", "UTC")
        config = replacement if replacement is not None else (json.loads(row[0]) if row else initial_config())
        prepare_tls(config)
        data = json.dumps(config, ensure_ascii=False)
        if not row or data != row[0]:
            db.execute("INSERT OR REPLACE INTO settings VALUES (1,?,?)", (data, tz))
    return config, tz


def run():
    os.umask(0o077)
    if sys.argv[1:] == ["import"]:
        config = yaml.safe_load(sys.stdin)
        if not isinstance(config, dict) or not {"core", "relay", "http"} <= config.keys():
            raise ValueError("expected a complete Relay configuration on stdin")
        load_profile(config)
        return
    if sys.argv[1:]:
        raise ValueError("expected import or no arguments")
    config, tz = load_profile()
    fd = os.memfd_create("relay-config", flags=0)
    with os.fdopen(os.dup(fd), "w") as out:
        yaml.safe_dump(config, out, sort_keys=False, allow_unicode=True)
    os.lseek(fd, 0, os.SEEK_SET)
    uid, gid = pwd.getpwnam("relay").pw_uid, grp.getgrnam("relay").gr_gid
    os.fchown(fd, uid, gid)
    os.fchmod(fd, 0o400)
    os.initgroups("relay", gid)
    os.setgid(gid)
    os.setuid(uid)
    os.execve("/app/relay", ["relay", "-config", f"/proc/self/fd/{fd}"], {"PATH": "/usr/bin:/bin", "TZ": tz})


if __name__ == "__main__":
    try:
        run()
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error, yaml.YAMLError) as exc:
        # PyYAML diagnostics may quote private source values.
        detail = "invalid legacy YAML" if isinstance(exc, yaml.YAMLError) else str(exc)
        sys.exit(f"[ligament-relay] Configuration failed: {detail}")

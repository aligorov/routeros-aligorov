#!/usr/bin/env python3
"""Manage one private SQLite configuration shared by certbot and coturn."""
import json
import os
import re
import secrets
import sqlite3
import sys
from pathlib import Path

DEFAULTS = {
    "REALM": "turn.example.com", "ACME_EMAIL": "admin@example.com",
    "EXTERNAL_IP": "auto", "TURN_USER": "ligament", "TURN_PASSWORD": "",
    "TURN_MIN_PORT": "49152", "TURN_MAX_PORT": "49250", "TZ": "UTC",
}
GROUPS = {
    "certbot": ("REALM", "ACME_EMAIL", "TZ"),
    "ice": tuple(k for k in DEFAULTS if k != "ACME_EMAIL"),
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate setting")
        result[key] = value
    return result


def validate(key, value):
    if key not in DEFAULTS or not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ValueError("invalid setting")
    if key == "REALM" and (len(value) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", x) for x in value.split("."))):
        raise ValueError("invalid REALM")
    if key == "TURN_USER" and ":" in value:
        raise ValueError("invalid TURN_USER")
    if key == "TURN_PASSWORD" and value == "change-me":
        raise ValueError("choose a private TURN password")
    if key in ("TURN_MIN_PORT", "TURN_MAX_PORT") and not (value.isdecimal() and 1 <= int(value) <= 65535):
        raise ValueError("invalid relay port")


def main(dbpath, cmd, args):
    with sqlite3.connect(dbpath, timeout=15) as db:
        db.execute("BEGIN IMMEDIATE" if cmd != "get" else "BEGIN")
        db.execute("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        if cmd == "init":
            for key in GROUPS[args[0]]:
                if db.execute("SELECT 1 FROM settings WHERE name=?", (key,)).fetchone():
                    continue
                value = os.environ.get(key) or DEFAULTS[key]
                if key == "TURN_PASSWORD" and value in ("", "change-me"):
                    value = secrets.token_urlsafe(32)
                validate(key, value)
                db.execute("INSERT INTO settings VALUES (?,?)", (key, value))
        elif cmd == "set":
            # Accept a JSON object on stdin so secrets are never arguments.
            values = json.load(sys.stdin)
            if not isinstance(values, dict):
                raise ValueError("expected a JSON object on stdin")
            for key, value in values.items():
                validate(key, value)
                db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, value))
        elif cmd == "import":
            # Require a complete legacy profile and refuse to overwrite any existing settings.
            # The transaction makes validation and insertion atomic for both containers.
            values = json.load(sys.stdin, object_pairs_hook=unique_object)
            if not isinstance(values, dict) or set(values) != set(DEFAULTS):
                raise ValueError("expected a complete settings profile")
            if db.execute("SELECT 1 FROM settings LIMIT 1").fetchone():
                raise ValueError("settings already exist")
            for key, value in values.items():
                validate(key, value)
                db.execute("INSERT INTO settings VALUES (?,?)", (key, value))
        elif cmd == "get":
            value, = db.execute("SELECT value FROM settings WHERE name=?", (args[0],)).fetchone()
            print(value)
        else:
            raise ValueError("use init, get, set or import")
        if cmd != "get":
            ports = dict(db.execute("SELECT name,value FROM settings WHERE name IN ('TURN_MIN_PORT','TURN_MAX_PORT')"))
            if int(ports.get("TURN_MIN_PORT", 1)) > int(ports.get("TURN_MAX_PORT", 65535)):
                raise ValueError("TURN_MIN_PORT exceeds TURN_MAX_PORT")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main(Path(sys.argv[1]), sys.argv[2], sys.argv[3:])
    except (ValueError, sqlite3.Error, OSError, KeyError, TypeError, IndexError):
        sys.exit("Could not read or validate Ligament ICE settings. Check the database and input.")

"""Private SQLite settings for Store Combine. Only the service reads the snapshot."""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
DEFAULTS = {
    "REPO_DIR": "", "STORE_BASE_URL": "https://aligorov.github.io/routeros-aligorov",
    "GITHUB_REPO": "aligorov/routeros-aligorov", "GITHUB_TOKEN": "", "PUBLISHER": "auto",
    "TELEGRAM_BOT_TOKEN": "", "TELEGRAM_ALLOWED_IDS": "", "MCP_TOKEN": "",
    "PORT": "8765", "APP_NAME_PREFIX": "A-", "ALLOW_UNAUTH_MCP": "0",
    "ROUTEROS_MCP_URL": "", "ROUTEROS_MCP_TOKEN": "", "ROUTEROS_MCP_ROUTER_ID": "local-router",
}
SECRETS = {"GITHUB_TOKEN", "MCP_TOKEN", "TELEGRAM_BOT_TOKEN", "ROUTEROS_MCP_TOKEN"}


def checked(key, value):
    if key not in DEFAULTS or not isinstance(value, str) or "\x00" in value:
        raise ValueError("Неизвестная настройка или недопустимый тип")
    if key == "PUBLISHER" and value not in ("auto", "local", "github-api"):
        raise ValueError("PUBLISHER должен быть auto, local или github-api")
    if key == "ALLOW_UNAUTH_MCP" and value not in ("0", "1"):
        raise ValueError("ALLOW_UNAUTH_MCP должен быть 0 или 1")
    if key == "PORT" and not (value.isdecimal() and 0 < int(value) < 65536):
        raise ValueError("PORT должен быть в диапазоне 1–65535")
    if key == "TELEGRAM_ALLOWED_IDS" and value:
        ids = [num.strip() for num in value.split(",")]
        if not all(re.fullmatch(r"[1-9][0-9]{0,15}", num) and int(num) <= 2**53-1 for num in ids):
            raise ValueError("TELEGRAM_ALLOWED_IDS должен содержать числовые ID через запятую")
        return ",".join(ids)
    if key == "REPO_DIR" and value and not Path(value).is_absolute():
        raise ValueError("REPO_DIR должен быть абсолютным путём")
    if key == "STORE_BASE_URL":
        url = urlsplit(value)
        if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("STORE_BASE_URL должен быть HTTP(S) URL каталога")
        return value.rstrip("/")
    if key == "ROUTEROS_MCP_URL" and value:
        url = urlsplit(value)
        if (url.scheme != "https" or not url.hostname or url.username or url.password
                or url.query or url.fragment):
            raise ValueError("ROUTEROS_MCP_URL должен быть HTTPS URL без учётных данных и параметров")
    if key == "ROUTEROS_MCP_ROUTER_ID" and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value):
        raise ValueError("ROUTEROS_MCP_ROUTER_ID: недопустимый идентификатор")
    if key == "GITHUB_REPO" and not re.fullmatch(r"[\w.-]+/[\w.-]+", value):
        raise ValueError("GITHUB_REPO должен иметь формат owner/repo")
    return value


def open_db(file):
    os.umask(0o077)
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory = file.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o022:
        raise ValueError("Каталог БД должен быть обычным каталогом без записи для группы и остальных")
    if os.geteuid() and directory.st_uid not in (0, os.geteuid()):
        raise ValueError("Проверьте владельца каталога БД")
    fd = os.open(file, os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Требуется отдельный обычный файл SQLite")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    db = sqlite3.connect(file, timeout=10)
    db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    return db


def create_profile(file):
    values = json.load(sys.stdin)
    if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
        raise ValueError("Ожидается словарь строковых настроек")
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=file.parent) as temp:
        source = Path(temp) / "profile.db"
        db = open_db(source)
        try:
            with db:
                db.executemany("INSERT INTO settings VALUES (?, ?)", values.items())
        finally:
            db.close()
        os.link(source, file)  # Atomic, fails if a destination already exists.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=ROOT / "data" / "store-combine.sqlite3")
    parser.add_argument("command", choices=("init", "set", "import-json", "read-service", "create-profile"))
    parser.add_argument("key", nargs="?", choices=list(DEFAULTS))
    args = parser.parse_args()
    if args.command == "read-service" and sys.stdout.isatty():
        parser.error("Снимок с секретами предназначен только для процесса сервиса")
    if args.command == "create-profile":
        create_profile(args.db)
        return
    changes = {}
    if args.command == "set":
        if args.key is None:
            parser.error("Укажите ключ")
        if sys.stdin.isatty():
            value = getpass.getpass("Значение: ") if args.key in SECRETS else input("Значение: ")
        else:
            value = sys.stdin.read().removesuffix("\n")
        changes[args.key] = checked(args.key, value)
    elif args.command == "import-json":
        changes = json.load(sys.stdin)
        if not isinstance(changes, dict):
            raise ValueError("Ожидается словарь настроек")
    db = open_db(args.db)
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            if args.command == "set":
                db.executemany("INSERT OR REPLACE INTO settings VALUES (?, ?)", changes.items())
            if args.command == "import-json":
                for key, value in changes.items():
                    if key not in DEFAULTS:
                        continue
                    value = checked(key, value)
                    old = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
                    if old and old[0] not in (value, DEFAULTS[key]):
                        raise ValueError("Конфликт при миграции " + key + ". Используйте set для явной замены")
                    db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, value))
            db.executemany("INSERT OR IGNORE INTO settings VALUES (?, ?)", DEFAULTS.items())
            if args.command == "read-service":
                values = {key: checked(key, value) for key, value in db.execute("SELECT key, value FROM settings")}
                print(json.dumps(values))
    finally:
        db.close()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, sqlite3.Error) as err:
        raise SystemExit(str(err))

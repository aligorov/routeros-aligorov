"""Canonical RouterOS catalog builder and validator used by CI and both publishers."""
import argparse
import html
import json
from pathlib import Path, PurePosixPath
import re
import sys
from urllib.parse import urlsplit

import yaml
from jsonschema.validators import validator_for


DEFAULT_URL = "https://aligorov.github.io/routeros-aligorov"
GENERATED = ("store.yaml", "default.yaml", "index.html")
SCHEMA = Path(__file__).resolve().parent / "schemas/routeros-app-yaml.schema.json"
PORT = re.compile(r"^(?:(\d+\.\d+\.\d+\.\d+|\[[a-zA-Z0-9]+\]):)?(\d+|\[[a-zA-Z0-9]+\]):(?:\d+|\[[a-zA-Z0-9]+\])(?:(?:/(tcp|udp))?(?::([^:]+))?(?::(tcp|udp))?)$")


def bindings(doc):
    for service_name, svc in doc["services"].items():
        for port in svc.get("ports") or []:
            if isinstance(port, dict):
                yield service_name, "0.0.0.0", str(port["published"]), port.get("protocol", "tcp")
                continue
            match = PORT.fullmatch(port)
            if not match:
                raise ValueError(f"{service_name}: invalid port {port}")
            address, host, slash_protocol, label, suffix_protocol = match.groups()
            protocol = slash_protocol or suffix_protocol or (label if label in ("udp", "tcp") else "tcp")
            yield service_name, address or "0.0.0.0", str(int(host)) if host.isdecimal() else host, protocol


def validate_and_render(entries, base_url, schema=SCHEMA, selected=()):
    url = urlsplit(base_url)
    if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("Нужен HTTP(S) адрес каталога без реквизитов доступа, query или fragment")
    base_url = base_url.rstrip("/")
    spec = schema if isinstance(schema, dict) else json.loads(Path(schema).read_text())
    validator = validator_for(spec)(spec)
    items = validate_entries(entries, base_url, validator)
    candidates = {}
    for index, entry in enumerate(entries):
        for filename, content in sorted(entry.get("releases", {}).items()):
            candidate = {**entry, "filename": filename, "yaml": content}
            key = f"{entry['dir']}/{filename}"
            candidates[key] = (index, candidate)
            try:
                validate_entries([*entries[:index], candidate, *entries[index+1:]], base_url, validator)
            except ValueError as exc:
                raise ValueError(f"apps/{key}: {exc}") from None
    if selected:
        unknown = set(selected) - candidates.keys()
        if unknown:
            raise ValueError(f"Неизвестный релиз: {', '.join(sorted(unknown))}")
        group = [candidates[key] for key in selected]
        if len({index for index, _ in group}) != len(group):
            raise ValueError("Для совместной проверки выберите один релиз на приложение")
    else:
        group = list(candidates.values())
        # Several versions of one app have no implicit ordering or preferred version.
        if len({index for index, _ in group}) != len(group):
            group = []
    if len(group) > 1:
        overlay = list(entries)
        for index, candidate in group:
            overlay[index] = candidate
        try:
            validate_entries(overlay, base_url, validator)
        except ValueError as exc:
            raise ValueError(f"Несовместимый набор релизов: {exc}") from None
    return render(items, base_url)


def validate_entries(entries, base_url, validator):
    items, errors, names, seen_ports = [], [], {}, {}
    if not entries:
        raise ValueError("В apps/ нет ни одного приложения")
    for entry in sorted(entries, key=lambda e: e["dir"]):
        folder = entry["dir"]
        filename = entry.get("filename", "app.yaml")
        source = f"apps/{folder}/{filename}"
        try:
            doc = yaml.safe_load(entry["yaml"])
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            line = f", строка {mark.line + 1}" if mark is not None else ""
            errors.append(f"{source}: ошибка синтаксиса YAML{line}")
            continue
        issues = list(validator.iter_errors(doc))
        if issues:
            errors.extend(f"{source}: нарушение правила {err.validator} ({list(err.absolute_path)})" for err in issues)
            continue
        if any(not isinstance(k, str) or not re.fullmatch("[a-zA-Z0-9_-]+", k) for k in doc["services"]):
            errors.append(f"{source}: недопустимое имя сервиса")
            continue
        name = doc.get("name", folder).lower()
        if name in names:
            errors.append(f"{source}: дублирующееся имя {name} ({names[name]})")
        names[name] = source
        icon = doc.get("icon")
        if icon and not icon.startswith(("http://", "https://")):
            if (str(PurePosixPath(icon)) != icon or icon.startswith("/") or ".." in PurePosixPath(icon).parts
                    or icon not in entry["files"]):
                errors.append(f"{source}: не найден файл иконки {icon}")
            doc["icon"] = f"{base_url}/apps/{folder}/{icon}"
        for svc_name, svc in doc["services"].items():
            env = svc.get("environment")
            if filename != "app.yaml" and env:
                errors.append(f"{source}: {svc_name}.environment должен быть пуст в релизе с конфигурацией из БД")
            if isinstance(env, dict):
                for key, value in env.items():
                    if isinstance(value, bool):
                        errors.append(f"{source}: {svc_name}.environment.{key} имеет тип bool; заключите в кавычки")
        for svc, address, host, proto in bindings(doc):
            where = f"{source} ({svc})"
            previous = seen_ports.setdefault((host, proto), {})
            if address == "0.0.0.0":
                other = next(iter(previous.values()), None)
            else:
                other = previous.get("0.0.0.0") or previous.get(address)
            if other:
                errors.append(f"{where}: конфликт порта {address}:{host}/{proto} ({other})")
            previous[address] = where
        items.append((folder, doc))
    if errors:
        raise ValueError("\n".join(errors))
    return items


def render(items, base_url):
    header = (
        "# =============================================================\n"
        "#  СГЕНЕРИРОВАН scripts/build.sh — НЕ РЕДАКТИРОВАТЬ ВРУЧНУЮ\n"
        "#  Источники приложений: apps/*/app.yaml\n"
        "# =============================================================\n"
    )
    store = header + yaml.safe_dump([doc for _, doc in items], allow_unicode=True, sort_keys=False, default_flow_style=False)
    # человекочитаемый вид для браузера
    cards = []
    for app_name, doc in items:
        icon = doc.get("icon", "")
        icon_img = f'<img src="{html.escape(icon)}" width="64" height="64">' if icon else ""
        cards.append(
            f'<div class="card"><div class="ico">{icon_img}</div>'
            f'<div><h3>{html.escape(str(doc.get("name", app_name)))}</h3>'
            f'<p class="cat">{html.escape(str(doc.get("category", "")))}</p>'
            f'<p>{html.escape(str(doc.get("descr", "")))}</p></div></div>'
        )
    index = f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<title>routeros-aligorov app-store</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
 body{{font-family:-apple-system,system-ui,sans-serif;background:#111418;color:#e5e7eb;margin:40px auto;max-width:720px}}
 h1{{font-size:1.4em}} .sub{{color:#9ca3af;margin-bottom:28px}}
 .card{{display:flex;gap:16px;background:#1b2027;border:1px solid #2a303a;border-radius:10px;padding:16px;margin-bottom:12px;align-items:center}}
 .card h3{{margin:0 0 4px}} .cat{{color:#60a5fa;font-size:.8em;margin:0 0 6px;text-transform:uppercase}}
 .ico img{{border-radius:10px}}
 code{{background:#1b2027;padding:2px 6px;border-radius:5px}}
</style></head><body>
<h1>routeros-aligorov — app-store</h1>
<p class="sub">Каталог контейнеров для MikroTik RouterOS. Подключение:
<code>{html.escape(base_url)}/store.yaml</code></p>
{''.join(cards)}
</body></html>
"""
    return {"store.yaml": store, "default.yaml": store, "index.html": index}


def disk_entries(root):
    result = []
    for app in sorted((root / "apps").iterdir()):
        if app.name.startswith(("_", ".")) or not app.is_dir():
            continue
        manifest = app / "app.yaml"
        if app.is_symlink() or manifest.is_symlink() or not manifest.is_file():
            raise ValueError(f"{manifest}: требуется обычный файл")
        files = [p.relative_to(app).as_posix() for p in app.rglob("*") if p.is_file() and not p.is_symlink()]
        releases = {}
        for candidate in sorted(app.glob("release-?*.yaml")):
            if candidate.is_symlink() or not candidate.is_file():
                raise ValueError(f"{candidate}: требуется обычный файл")
            releases[candidate.name] = candidate.read_text()
        result.append({"dir": app.name, "yaml": manifest.read_text(), "files": files, "releases": releases})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["build", "validate", "render"])
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--base-url", default=DEFAULT_URL)
    parser.add_argument("--schema", type=Path)
    parser.add_argument("--candidate", action="append", default=[], metavar="APP/release-VERSION.yaml",
                        help="Проверить совместимость выбранных релизов; можно указать несколько")
    args = parser.parse_args(argv)
    root = Path(args.root)
    if args.mode == "render":
        payload = json.load(sys.stdin)
        schema = json.loads(payload["schema"]) if payload.get("schema") else SCHEMA
        result = validate_and_render(payload["entries"], payload["baseUrl"], schema)
        json.dump(result, sys.stdout, ensure_ascii=False)
        return
    entries = disk_entries(root)
    outputs = validate_and_render(entries, args.base_url, args.schema or root / "schemas/routeros-app-yaml.schema.json",
                                  args.candidate)
    for filename, content in outputs.items():
        target = root / filename
        if args.mode == "validate":
            if not target.is_file() or target.read_bytes() != content.encode():
                raise ValueError(f"{target}: отличается от результата сборки")
        else:
            target.write_bytes(content.encode())
    checked = [f"{e['dir']}/{name}" for e in entries for name in sorted(e["releases"])]
    if checked:
        print(f"Проверены релизы: {', '.join(checked)}")
        if args.candidate:
            print(f"Проверен выбранный набор: {', '.join(args.candidate)}")
        elif any(len(e["releases"]) > 1 for e in entries):
            print("Релизы проверены отдельно; для проверки сочетания укажите --candidate APP/release-VERSION.yaml")
    print(f"OK: {', '.join(outputs)}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, yaml.YAMLError) as exc:
        sys.exit(str(exc))

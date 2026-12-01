#!/usr/bin/env python3
"""Check the generated catalog and optionally verify public images and Pages."""
import argparse
import json
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "service"))
import catalog

ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*"
IMAGE = re.compile(
    rf"^(?P<registry>[a-z0-9.-]+(?::[0-9]+)?)/(?P<repo>{COMPONENT}(?:/{COMPONENT})*)"
    r"(?::(?P<tag>[\w][\w.-]{0,127})|@(?P<digest>sha256:[a-f0-9]{64}))$"
)
PLATFORM = re.compile(r"^([a-z0-9]+)/([a-z0-9]+)(?:/([a-z0-9]+))?$")


def get(url, headers=None):
    request = Request(url, headers={"Accept": ACCEPT, "Cache-Control": "no-cache", **(headers or {})})
    with urlopen(request, timeout=20) as response:
        data = response.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        raise ValueError("ответ превышает 8 МиБ")
    return data


def get_json(url, headers=None):
    try:
        result = json.loads(get(url, headers))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("некорректный JSON от registry") from None
    if not isinstance(result, dict):
        raise ValueError("некорректный ответ registry")
    return result


def image_address(image):
    match = IMAGE.fullmatch(image)
    if not match:
        raise ValueError("укажите образ с явным registry и тегом или sha256 digest")
    registry, repo = match.group("registry", "repo")
    if registry == "docker.io":
        registry = "registry-1.docker.io"
        if "/" not in repo:
            repo = "library/" + repo
    return f"https://{registry}/v2/{repo}", repo, match.group("tag") or match.group("digest")


def bearer_token(challenge, repo):
    if not challenge or not challenge.lower().startswith("bearer "):
        raise ValueError("registry не поддерживает анонимную Bearer-аутентификацию")
    fields = dict(re.findall(r'([a-zA-Z_][\w-]*)="([^"\r\n]*)"', challenge[7:]))
    realm = fields.get("realm", "")
    parsed = urlsplit(realm)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("registry указал недопустимый адрес авторизации")
    query = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k not in ("scope", "service")]
    if fields.get("service"):
        query.append(("service", fields["service"]))
    query.append(("scope", f"repository:{repo}:pull"))
    endpoint = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))
    response = get_json(endpoint)
    token = response.get("token") or response.get("access_token")
    if not isinstance(token, str) or not token:
        raise ValueError("registry не выдал анонимный токен")
    return token


def registry_get(url, repo, headers):
    try:
        return get_json(url, headers)
    except HTTPError as exc:
        if exc.code != 401 or headers:
            raise
        token = bearer_token(exc.headers.get("WWW-Authenticate"), repo)
        headers["Authorization"] = f"Bearer {token}"
        return get_json(url, headers)


def matches_platform(item, platform):
    os_name, architecture, variant = platform
    return (isinstance(item, dict) and item.get("os") == os_name
            and item.get("architecture") == architecture
            and (variant is None or item.get("variant") == variant))


def check_image(image, platforms=(("linux", "arm64", None),)):
    try:
        base, repo, reference = image_address(image)
        headers = {}
        manifest = registry_get(f"{base}/manifests/{reference}", repo, headers)
        if "manifests" in manifest:
            descriptors = manifest["manifests"]
            if not isinstance(descriptors, list):
                raise ValueError("некорректный индекс образа")
            available = [item.get("platform") for item in descriptors if isinstance(item, dict)]
        else:
            config = manifest.get("config")
            digest = config.get("digest") if isinstance(config, dict) else None
            if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
                raise ValueError("в манифесте нет корректного digest конфигурации")
            available = [registry_get(f"{base}/blobs/{digest}", repo, headers)]
        missing = ["/".join(part for part in platform if part) for platform in platforms
                   if not any(matches_platform(item, platform) for item in available)]
        if missing:
            raise ValueError("нет платформ: " + ", ".join(missing))
    except HTTPError as exc:
        if exc.code in (401, 403, 404):
            reason = f"HTTP {exc.code}: ресурс недоступен анонимно (приватный или отсутствует)"
        else:
            reason = f"HTTP {exc.code} от registry"
        raise ValueError(f"{image}: {reason}") from None
    except (URLError, TimeoutError, OSError):
        raise ValueError(f"{image}: ошибка соединения с registry") from None
    except ValueError as exc:
        raise ValueError(f"{image}: {exc}") from None


def checked_store():
    generated = catalog.validate_and_render(catalog.disk_entries(ROOT), catalog.DEFAULT_URL)
    data = (ROOT / "store.yaml").read_text(encoding="utf-8")
    if data != generated["store.yaml"]:
        raise ValueError("store.yaml отличается от каталога, собранного из apps/*/app.yaml")
    store = yaml.safe_load(data)
    if not isinstance(store, list):
        raise ValueError("store.yaml должен содержать список приложений")
    return store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", action="store_true", help="проверить опубликованные публичные OCI-образы")
    parser.add_argument("--platform", action="append", metavar="OS/ARCH[/VARIANT]",
                        help="требуемая платформа; можно повторить (по умолчанию linux/arm64)")
    parser.add_argument("--published", action="store_true", help="сравнить каталог с GitHub Pages после публикации")
    args = parser.parse_args()
    store = checked_store()
    print("OK: локальный store.yaml соответствует манифестам")
    if args.platform and not args.images:
        parser.error("--platform требует --images")
    platform_names = args.platform or ["linux/arm64"]
    platforms = []
    for name in platform_names:
        match = PLATFORM.fullmatch(name)
        if not match:
            parser.error(f"неверная платформа: {name}")
        platforms.append(match.groups())
    if args.images:
        images = sorted({service["image"] for app in store for service in app["services"].values()})
        if not images:
            raise ValueError("в каталоге нет образов")
        for image in images:
            check_image(image, platforms)
            print(f"OK: {image} — публичный манифест {', '.join(platform_names)}")
    if args.published:
        try:
            remote = yaml.safe_load(get(catalog.DEFAULT_URL + "/store.yaml"))
        except (HTTPError, URLError, TimeoutError, OSError):
            raise ValueError("не удалось получить опубликованный каталог") from None
        if remote != store:
            raise ValueError("опубликованный store.yaml отличается от локального каталога")
        print("OK: опубликованный store.yaml совпадает с локальным каталогом")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, yaml.YAMLError) as exc:
        sys.exit(str(exc))

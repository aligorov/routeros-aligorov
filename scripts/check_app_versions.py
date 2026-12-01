#!/usr/bin/env python3
"""Check release tags against the versions compiled into the two apps."""

from pathlib import Path
import re
import sys

import yaml

ROOT = Path(__file__).resolve().parent.parent
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"


def single_match(pattern: str, content: str, source: Path) -> str:
    matches = re.findall(pattern, content, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"{source}: expected exactly one version, found {len(matches)}")
    return matches[0]


def check_app(directory: str, service: str, repository: str, version_file: str,
              version_pattern: str, allow_db_suffix: bool = False) -> None:
    app_dir = ROOT / "apps" / directory
    manifest_path = app_dir / "app.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    image = manifest["services"][service]["image"]
    suffix = r"(?:-db\.[0-9]+)?" if allow_db_suffix else ""
    tag = single_match(rf"^{re.escape(repository)}:({VERSION}{suffix})$", image, manifest_path)
    core_version = tag.split("-", 1)[0]
    actual_version = single_match(version_pattern, (app_dir / version_file).read_text(encoding="utf-8"),
                                  app_dir / version_file)
    description_version = single_match(rf"\(v({VERSION})\)", manifest["descr"], manifest_path)
    if actual_version != core_version or description_version != core_version:
        raise ValueError(f"{directory}: image tag {tag}, compiled version {actual_version}, "
                         f"description version {description_version}")

    release_path = app_dir / f"release-{tag}.yaml"
    if release_path.exists():
        release = yaml.safe_load(release_path.read_text(encoding="utf-8"))
        release_image = release["services"][service]["image"]
        release_version = single_match(rf"\(v({VERSION})\)", release["descr"], release_path)
        if release_image != image or release_version != core_version:
            raise ValueError(f"{release_path}: image or description differs from {manifest_path}")
    print(f"{directory}: tag {tag}, compiled version {actual_version} — OK")


def main() -> int:
    try:
        check_app("a-amneziawg-mikrotik", "a-amneziawg-mikrotik",
                  "ghcr.io/aligorov/routeros-aligorov/amneziawg-mikrotik", "image/awg-ctl/settings.go",
                  rf'^const AppVersion = "({VERSION})"$')
        check_app("mikrotik-mcp", "mikrotik-mcp",
                  "ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server", "README.md",
                  rf"^- Образ: `ghcr\.io/aligorov/routeros-aligorov/mikrotik-mcp-server:({VERSION})`")
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        print(f"Version check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

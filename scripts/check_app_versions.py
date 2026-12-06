#!/usr/bin/env python3
"""Check image references and release versions against the compiled apps."""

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
              version_pattern: str, allow_db_suffix: bool = False,
              fixed_image_tag: str | None = None,
              pin_release_manifests: bool = False) -> None:
    app_dir = ROOT / "apps" / directory
    manifest_path = app_dir / "app.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    image = manifest["services"][service]["image"]
    actual_version = single_match(version_pattern, (app_dir / version_file).read_text(encoding="utf-8"),
                                  app_dir / version_file)
    description_version = single_match(rf"\(v({VERSION})\)", manifest["descr"], manifest_path)
    if fixed_image_tag is not None:
        tag = single_match(rf"^{re.escape(repository)}:({re.escape(fixed_image_tag)})$", image, manifest_path)
        core_version = description_version
        release_tag = core_version
    else:
        suffix = r"(?:-db\.[0-9]+)?" if allow_db_suffix else ""
        tag = single_match(rf"^{re.escape(repository)}:({VERSION}{suffix})$", image, manifest_path)
        core_version = tag.split("-", 1)[0]
        release_tag = tag
    if actual_version != core_version or description_version != core_version:
        raise ValueError(f"{directory}: image tag {tag}, compiled version {actual_version}, "
                         f"description version {description_version}")
    if re.fullmatch(r"[0-9]+", tag) and core_version.partition(".")[0] != tag:
        raise ValueError(f"{directory}: version {core_version} is outside image channel {tag}")

    release_path = app_dir / f"release-{release_tag}.yaml"
    if (fixed_image_tag is not None or pin_release_manifests) and not release_path.is_file():
        raise ValueError(f"{release_path}: release manifest is missing")
    release_paths = sorted(app_dir.glob("release-*.yaml")) if pin_release_manifests else [release_path]
    for candidate in release_paths:
        if not candidate.exists():
            continue
        expected_image = image
        expected_version = core_version
        if pin_release_manifests:
            expected_version = single_match(rf"^release-({VERSION})\.yaml$", candidate.name, candidate)
            expected_image = f"{repository}:{expected_version}"
        release = yaml.safe_load(candidate.read_text(encoding="utf-8"))
        release_image = release["services"][service]["image"]
        release_version = single_match(rf"\(v({VERSION})\)", release["descr"], candidate)
        if release_image != expected_image or release_version != expected_version:
            raise ValueError(f"{candidate}: image or description differs from expected "
                             f"{expected_image} (v{expected_version})")
    print(f"{directory}: tag {tag}, compiled version {actual_version} — OK")


def main() -> int:
    try:
        check_app("a-amneziawg-mikrotik", "a-amneziawg-mikrotik",
                  "ghcr.io/aligorov/routeros-aligorov/amneziawg-mikrotik", "image/awg-ctl/settings.go",
                  rf'^const AppVersion = "({VERSION})"$', fixed_image_tag="stable")
        check_app("mikrotik-mcp", "mikrotik-mcp",
                  "ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server", "README.md",
                  rf"^- Образ: `ghcr\.io/aligorov/routeros-aligorov/mikrotik-mcp-server:({VERSION})`",
                  fixed_image_tag="3", pin_release_manifests=True)
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        print(f"Version check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

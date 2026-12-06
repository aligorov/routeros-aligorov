import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_app_versions as checker


class VersionChecks(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = self.root / "apps" / "example"
        self.app.mkdir(parents=True)
        self.root_patch = patch.object(checker, "ROOT", self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    def write_manifest(self, filename: str, tag: str, version: str) -> None:
        (self.app / filename).write_text(
            f'descr: "Application (v{version})"\n'
            f'services:\n  example:\n    image: registry/example:{tag}\n', encoding="utf-8")

    def check(self, tag: str, compiled: str, allow_db_suffix: bool = False,
              fixed_image_tag: str | None = None, description_version: str | None = None,
              pin_release_manifests: bool = False) -> None:
        self.write_manifest("app.yaml", tag, description_version or tag.split("-", 1)[0])
        (self.app / "version.txt").write_text(compiled, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            checker.check_app("example", "example", "registry/example", "version.txt",
                              rf"^({checker.VERSION})$", allow_db_suffix, fixed_image_tag,
                              pin_release_manifests)

    def test_old_version_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "compiled version 1.7.6"):
            self.check("1.7.7", "1.7.6")

    def test_db_suffix_is_separate_from_compiled_version(self) -> None:
        self.check("2.0.5-db.1", "2.0.5", allow_db_suffix=True)
        with self.assertRaisesRegex(ValueError, "compiled version 2.0.4"):
            self.check("2.0.5-db.1", "2.0.4", allow_db_suffix=True)

    def test_stable_tag_validates_compiled_and_release_versions(self) -> None:
        self.write_manifest("release-1.7.14.yaml", "stable", "1.7.14")
        self.check("stable", "1.7.14", fixed_image_tag="stable", description_version="1.7.14")
        with self.assertRaisesRegex(ValueError, "compiled version 1.7.13"):
            self.check("stable", "1.7.13", fixed_image_tag="stable", description_version="1.7.14")
        self.write_manifest("release-1.7.14.yaml", "1.7.14", "1.7.14")
        with self.assertRaisesRegex(ValueError, "image or description differs"):
            self.check("stable", "1.7.14", fixed_image_tag="stable", description_version="1.7.14")
        self.write_manifest("release-1.7.14.yaml", "stable", "1.7.13")
        with self.assertRaisesRegex(ValueError, "image or description differs"):
            self.check("stable", "1.7.14", fixed_image_tag="stable", description_version="1.7.14")

    def test_stable_release_manifest_is_required(self) -> None:
        with self.assertRaisesRegex(ValueError, "release-1.7.14.yaml: release manifest is missing"):
            self.check("stable", "1.7.14", fixed_image_tag="stable", description_version="1.7.14")

    def test_major_channel_accepts_versioned_release_manifests(self) -> None:
        self.write_manifest("release-3.0.0.yaml", "3.0.0", "3.0.0")
        self.write_manifest("release-3.1.0.yaml", "3.1.0", "3.1.0")
        self.check("3", "3.1.0", fixed_image_tag="3", description_version="3.1.0",
                   pin_release_manifests=True)

    def test_major_channel_rejects_release_from_different_major_version(self) -> None:
        with self.assertRaisesRegex(ValueError, "outside image channel"):
            self.check("3", "4.0.0", fixed_image_tag="3", description_version="4.0.0",
                       pin_release_manifests=True)

    def test_channel_rejects_unpinned_historical_manifest(self) -> None:
        self.write_manifest("release-3.0.0.yaml", "3", "3.0.0")
        self.write_manifest("release-3.0.1.yaml", "3.0.1", "3.0.1")
        with self.assertRaisesRegex(ValueError, r"release-3\.0\.0\.yaml: image or description differs"):
            self.check("3", "3.0.1", fixed_image_tag="3", description_version="3.0.1",
                       pin_release_manifests=True)

    def test_numeric_apps_reject_stable_tag(self) -> None:
        with self.assertRaises(ValueError):
            self.check("stable", "1.7.14", description_version="1.7.14")

    def test_fixed_tag_rejects_numeric_image(self) -> None:
        with self.assertRaises(ValueError):
            self.check("1.7.14", "1.7.14", fixed_image_tag="stable", description_version="1.7.14")


if __name__ == "__main__":
    unittest.main()

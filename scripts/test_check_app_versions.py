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

    def check(self, tag: str, compiled: str, allow_db_suffix: bool = False) -> None:
        (self.app / "app.yaml").write_text(
            f'descr: "Application (v{tag.split("-", 1)[0]})"\n'
            f'services:\n  example:\n    image: registry/example:{tag}\n', encoding="utf-8")
        (self.app / "version.txt").write_text(compiled, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            checker.check_app("example", "example", "registry/example", "version.txt",
                              rf"^({checker.VERSION})$", allow_db_suffix)

    def test_old_version_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "compiled version 1.7.6"):
            self.check("1.7.7", "1.7.6")

    def test_db_suffix_is_separate_from_compiled_version(self) -> None:
        self.check("2.0.5-db.1", "2.0.5", allow_db_suffix=True)
        with self.assertRaisesRegex(ValueError, "compiled version 2.0.4"):
            self.check("2.0.5-db.1", "2.0.4", allow_db_suffix=True)


if __name__ == "__main__":
    unittest.main()

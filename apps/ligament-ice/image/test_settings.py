import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("settings.py")
PROFILE = {
    "REALM": "turn.test.net", "ACME_EMAIL": "turn@test.net",
    "EXTERNAL_IP": "auto", "TURN_USER": "alice", "TURN_PASSWORD": "private-password",
    "TURN_MIN_PORT": "49152", "TURN_MAX_PORT": "49250", "TZ": "UTC",
}


class LegacyImportTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "ice-settings.db"

    def run_settings(self, command, profile, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.db), command, *args],
            input=json.dumps(profile), capture_output=True, text=True, check=False,
        )

    def rows(self):
        with sqlite3.connect(self.db) as db:
            tables = db.execute("SELECT name FROM sqlite_master WHERE name='settings'").fetchall()
            return dict(db.execute("SELECT name,value FROM settings")) if tables else {}

    def test_import_preserves_complete_profile_and_rejects_overwrite(self):
        self.assertEqual(self.run_settings("import", PROFILE).returncode, 0)
        self.assertEqual(self.rows(), PROFILE)
        changed = {**PROFILE, "TURN_PASSWORD": "another-private-password"}
        result = self.run_settings("import", changed)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.rows(), PROFILE)
        self.assertNotIn(changed["TURN_PASSWORD"], result.stdout + result.stderr)

    def test_both_services_keep_imported_values(self):
        self.assertEqual(self.run_settings("import", PROFILE).returncode, 0)
        for group in ("ice", "certbot"):
            self.assertEqual(self.run_settings("init", {}, group).returncode, 0)
        self.assertEqual(self.rows(), PROFILE)

    def test_rejects_incomplete_invalid_and_inverted_port_profiles_atomically(self):
        incomplete = {key: value for key, value in PROFILE.items() if key != "TURN_PASSWORD"}
        bad_password = {**PROFILE, "TURN_PASSWORD": "change-me"}
        bad_ports = {**PROFILE, "TURN_MIN_PORT": "60000", "TURN_MAX_PORT": "50000"}
        for profile in (incomplete, bad_password, bad_ports):
            with self.subTest(profile_keys=sorted(profile)):
                result = self.run_settings("import", profile)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.rows(), {})
                self.assertNotIn(PROFILE["TURN_PASSWORD"], result.stdout + result.stderr)

    def test_rejects_duplicate_keys(self):
        raw = json.dumps(PROFILE)[:-1] + ', "TURN_USER": "other"}'
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.db), "import"],
            input=raw, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.rows(), {})


if __name__ == "__main__":
    unittest.main()

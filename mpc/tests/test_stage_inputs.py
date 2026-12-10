from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "mpc" / "scripts" / "stage-inputs.py"


class StageInputTests(unittest.TestCase):
    def run_stage(self, payloads: list[dict], count: int | None = None):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        source = base / "source"
        destination = base / "player-data"
        source.mkdir(mode=0o700)
        for index, payload in enumerate(payloads):
            input_path = source / f"party-{index}.json"
            input_path.write_text(json.dumps(payload), encoding="utf-8")
            input_path.chmod(0o600)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(source), str(destination), str(count or len(payloads))],
            capture_output=True,
            text=True,
            check=False,
        )
        return result, destination

    def test_stages_policy_values_and_four_big_endian_salt_limbs(self):
        salt = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        payload = {"capacity": 500, "compliant": 1, "risk": 40, "salt": salt}
        result, destination = self.run_stage([payload, payload])
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = "500 1 40 283686952306183 579005069656919567 1157726452361532951 1736447835066146335\n"
        staged = destination / "Input-P0-0"
        self.assertEqual(staged.read_text(encoding="ascii"), expected)
        self.assertEqual(staged.stat().st_mode & 0o777, 0o600)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o700)
        self.assertEqual(len(staged.read_text(encoding="ascii").split()), 7)

    def test_rejects_missing_or_extra_json_fields(self):
        payload = {"capacity": 1, "compliant": 1, "risk": 0}
        result, _ = self.run_stage([payload, payload])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exactly these keys", result.stderr)

    def test_rejects_non_integer_policy_values_and_boolean(self):
        payload = {"capacity": True, "compliant": 1, "risk": 0, "salt": "0x" + "11" * 32}
        result, _ = self.run_stage([payload, payload])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("JSON integers", result.stderr)

    def test_rejects_malformed_salt(self):
        payload = {"capacity": 1, "compliant": 1, "risk": 0, "salt": "0x1234"}
        result, _ = self.run_stage([payload, payload])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("32-byte hexadecimal", result.stderr)

    def test_rejects_symlink_input_directory(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        source = base / "source"
        source.mkdir(mode=0o700)
        payload = {"capacity": 1, "compliant": 1, "risk": 0, "salt": "0x" + "11" * 32}
        for index in range(2):
            path = source / f"party-{index}.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            path.chmod(0o600)
        alias = base / "source-link"
        alias.symlink_to(source, target_is_directory=True)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(alias), str(base / "player-data"), "2"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not be a symlink", result.stderr)

    def test_refuses_to_overwrite_existing_player_input(self):
        payload = {"capacity": 1, "compliant": 1, "risk": 0, "salt": "0x" + "11" * 32}
        result, destination = self.run_stage([payload, payload])
        self.assertEqual(result.returncode, 0, result.stderr)
        path = destination / "Input-P0-0"
        before = path.read_bytes()
        second = subprocess.run(
            [sys.executable, str(SCRIPT), str(path.parent.parent / "source"), str(destination), "2"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(second.returncode, 0)
        self.assertIn("refusing to overwrite", second.stderr)
        self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()

"""Exit-code contract tests for the GitHub Action entrypoint (run_scan.py)."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(scan_path: str, fail_on: str) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "SCAN_PATH": scan_path, "FAIL_ON": fail_on,
               "REPORT_PATH": str(Path(tmp) / "report.md")}
        return subprocess.run([sys.executable, str(ROOT / "run_scan.py")],
                              env=env, capture_output=True, text=True, cwd=ROOT)


class ExitCodeTest(unittest.TestCase):
    def test_vulnerable_fails_on_high(self):
        self.assertEqual(run("examples/vulnerable", "High").returncode, 1)

    def test_fixed_passes_on_high(self):
        # Only finding left is the intentional login/health permitAll (Medium).
        self.assertEqual(run("examples/fixed", "High").returncode, 0)

    def test_fixed_fails_on_medium(self):
        self.assertEqual(run("examples/fixed", "Medium").returncode, 1)

    def test_never_always_passes(self):
        self.assertEqual(run("examples/vulnerable", "never").returncode, 0)

    def test_missing_path_is_usage_error(self):
        self.assertEqual(run("does-not-exist", "High").returncode, 2)

    def test_bad_fail_on_is_usage_error(self):
        self.assertEqual(run("examples/fixed", "Critical").returncode, 2)


if __name__ == "__main__":
    unittest.main()

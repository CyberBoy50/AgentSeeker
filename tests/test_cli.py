"""Tests for the CLI and the unified-diff helper."""

import shutil
import tempfile
import unittest
from pathlib import Path

from agentseeker import __version__
from agentseeker.cli import main
from agentseeker.patch import make_diff

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sample_project"


class TestMakeDiff(unittest.TestCase):
    def test_diff_shows_removed_and_added_lines(self):
        diff = make_diff("a.py", "x = eval(y)\n", "x = ast.literal_eval(y)\n")
        self.assertIn("-x = eval(y)", diff)
        self.assertIn("+x = ast.literal_eval(y)", diff)
        self.assertIn("a/a.py", diff)
        self.assertIn("b/a.py", diff)

    def test_identical_text_gives_empty_diff(self):
        self.assertEqual(make_diff("a.py", "x = 1\n", "x = 1\n"), "")


class TestCli(unittest.TestCase):
    def test_version_flag(self):
        self.assertEqual(main(["--version"]), 0)

    def test_no_command_returns_error(self):
        self.assertEqual(main([]), 2)

    def test_unknown_rule_returns_error(self):
        self.assertEqual(main(["fix", "--project", str(FIXTURE), "--rules", "FIX-999"]), 2)

    def test_scan_on_fixture_returns_zero(self):
        self.assertEqual(main(["scan", "--project", str(FIXTURE)]), 0)

    def test_fix_dry_run_on_fixture_copy_returns_zero_and_changes_nothing(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            dest = tmp / "proj"
            shutil.copytree(FIXTURE, dest)
            before = (dest / "vulnerable.py").read_text()
            self.assertEqual(
                main(["fix", "--project", str(dest), "--dry-run", "--yes"]), 0)
            self.assertEqual((dest / "vulnerable.py").read_text(), before)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_run_dry_run_on_fixture_copy(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            dest = tmp / "proj"
            shutil.copytree(FIXTURE, dest)
            self.assertEqual(
                main(["run", "fix eval", "--project", str(dest), "--dry-run", "--yes"]), 0)
            self.assertIn("eval(", (dest / "vulnerable.py").read_text())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_missing_project_dir_returns_error(self):
        self.assertEqual(main(["scan", "--project", "/tmp/no-such-dir-xyz"]), 2)

    def test_version_string_is_set(self):
        self.assertTrue(__version__.startswith("1."))


if __name__ == "__main__":
    unittest.main()

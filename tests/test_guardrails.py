"""Tests for guardrails: path containment, command allowlist, logging."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentseeker.guardrails import ActionLog, GuardrailError, ProjectGuard

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sample_project"


class GuardrailSetup(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.guard = ProjectGuard(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestPathContainment(GuardrailSetup):
    def test_file_inside_project_allowed(self):
        p = self.guard.check_path("sub/file.py")
        self.assertTrue(str(p).startswith(str(self.tmp)))

    def test_dotdot_escape_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_path("../outside.py")

    def test_absolute_path_outside_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_path("/etc/passwd")

    def test_dotenv_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_path(".env")

    def test_pem_file_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_path("server.pem")

    def test_key_file_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_path("id_rsa")

    def test_ssh_dir_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_path(".ssh/config")

    def test_nonexistent_project_dir_rejected(self):
        with self.assertRaises(GuardrailError):
            ProjectGuard(self.tmp / "does-not-exist")

    def test_system_dir_rejected(self):
        with self.assertRaises(GuardrailError):
            ProjectGuard("/etc")


class TestCommandAllowlist(GuardrailSetup):
    def test_unittest_command_allowed(self):
        argv = [sys.executable, "-m", "unittest", "discover"]
        self.assertEqual(self.guard.check_command(argv), argv)

    def test_pytest_command_allowed(self):
        argv = [sys.executable, "-m", "pytest", "-q"]
        self.assertEqual(self.guard.check_command(argv), argv)

    def test_git_status_allowed(self):
        self.assertEqual(self.guard.check_command(["git", "status"]), ["git", "status"])

    def test_rm_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_command(["rm", "-rf", "/"])

    def test_curl_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_command(["curl", "https://example.com"])

    def test_python_dash_c_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_command([sys.executable, "-c", "print(1)"])

    def test_git_push_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_command(["git", "push"])

    def test_pip_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_command(["pip", "install", "requests"])

    def test_empty_command_blocked(self):
        with self.assertRaises(GuardrailError):
            self.guard.check_command([])


class TestRunTests(unittest.TestCase):
    def test_fixture_tests_pass(self):
        guard = ProjectGuard(FIXTURE)
        result = guard.run_tests()
        self.assertTrue(result["ran"])
        self.assertTrue(result["passed"], msg=result.get("combined", ""))

    def test_missing_tests_dir_reports_not_ran(self):
        with tempfile.TemporaryDirectory() as tmp:
            guard = ProjectGuard(tmp)
            result = guard.run_tests()
            self.assertFalse(result["ran"])
            self.assertFalse(result["passed"])


class TestActionLog(unittest.TestCase):
    def test_record_and_read_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = ActionLog(Path(tmp) / "log.jsonl")
            log.record(1, "plan", "task='x'")
            log.record(2, "blocked", "rm -rf", allowed=False)
            entries = log.entries()
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0]["action"], "plan")
            self.assertFalse(entries[1]["allowed"])
            self.assertIn("ts", entries[0])

    def test_empty_log_returns_empty_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = ActionLog(Path(tmp) / "log.jsonl")
            self.assertEqual(log.entries(), [])

    def test_log_file_is_valid_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log.jsonl"
            log = ActionLog(path)
            log.record(1, "plan")
            for line in path.read_text().splitlines():
                json.loads(line)  # raises if invalid JSON


if __name__ == "__main__":
    unittest.main()

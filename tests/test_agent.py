"""Tests for the agent loop: selection, dry-run, approval, step limit."""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentseeker.agent import Agent, select_rules, ALL_RULE_IDS

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sample_project"


def copy_fixture():
    tmp = Path(tempfile.mkdtemp())
    dest = tmp / "proj"
    shutil.copytree(FIXTURE, dest)
    return tmp, dest


class TestSelectRules(unittest.TestCase):
    def test_eval_keyword(self):
        self.assertEqual(select_rules("replace eval usage"), ["FIX-001"])

    def test_security_keyword_selects_all(self):
        self.assertEqual(select_rules("fix security issues"), ALL_RULE_IDS)

    def test_validation_keyword(self):
        rules = select_rules("add input validation")
        self.assertIn("FIX-011", rules)
        self.assertIn("FIX-012", rules)

    def test_unknown_task_falls_back_to_all(self):
        self.assertEqual(select_rules("make the code nicer"), ALL_RULE_IDS)

    def test_multiple_keywords_merge(self):
        rules = select_rules("fix eval and md5 hashing")
        self.assertIn("FIX-001", rules)
        self.assertIn("FIX-008", rules)


class TestAgentScan(unittest.TestCase):
    def test_scan_finds_all_vulnerable_patterns(self):
        _tmp, proj = copy_fixture()
        try:
            agent = Agent(proj)
            report = agent.scan()
            ids = {f["rule_id"] for f in report.findings}
            for expected in ("FIX-001", "FIX-002", "FIX-003", "FIX-004", "FIX-005",
                             "FIX-006", "FIX-007", "FIX-008", "FIX-009", "FIX-010",
                             "FIX-011", "FIX-012", "FIX-013"):
                self.assertIn(expected, ids, f"missing {expected}")
            self.assertEqual(report.files_changed, [])
        finally:
            shutil.rmtree(_tmp, ignore_errors=True)

    def test_scan_changes_nothing(self):
        tmp, proj = copy_fixture()
        try:
            before = (proj / "vulnerable.py").read_text()
            Agent(proj).scan()
            self.assertEqual((proj / "vulnerable.py").read_text(), before)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_scan_clean_project_has_no_findings(self):
        tmp, proj = copy_fixture()
        try:
            (proj / "vulnerable.py").unlink()
            report = Agent(proj).scan()
            self.assertEqual(report.findings, [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestAgentDryRun(unittest.TestCase):
    def test_dry_run_shows_diff_but_changes_nothing(self):
        tmp, proj = copy_fixture()
        try:
            before = (proj / "vulnerable.py").read_text()
            agent = Agent(proj, dry_run=True, auto_approve=True)
            report = agent.run("fix security issues")
            self.assertTrue(report.dry_run)
            self.assertTrue(report.diffs)
            self.assertIn("ast.literal_eval", "\n".join(report.diffs))
            self.assertEqual((proj / "vulnerable.py").read_text(), before)
            self.assertEqual(report.files_changed, [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestAgentFix(unittest.TestCase):
    def test_fix_with_yes_applies_patches_and_tests_pass(self):
        tmp, proj = copy_fixture()
        try:
            agent = Agent(proj, auto_approve=True)
            report = agent.fix()
            self.assertTrue(report.approved)
            self.assertIn("vulnerable.py", report.files_changed)
            text = (proj / "vulnerable.py").read_text()
            self.assertIn("ast.literal_eval", text)
            self.assertIn("shell=False", text)
            self.assertIn("except Exception:", text)
            self.assertIn("hashlib.sha256", text)
            self.assertNotIn("hunter2", text)
            self.assertTrue(report.tests.get("passed"), msg=report.tests.get("combined", ""))
            self.assertLessEqual(report.steps_used, 10)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_fix_finding_only_rules_stay_in_report(self):
        tmp, proj = copy_fixture()
        try:
            report = Agent(proj, auto_approve=True).fix()
            human = [f for f in report.findings if not f["auto_fix"]]
            self.assertTrue(any(f["rule_id"] == "FIX-002" for f in human))
            self.assertTrue(any(f["rule_id"] == "FIX-005" for f in human))
            # exec() and pickle.loads() are NOT rewritten
            text = (proj / "vulnerable.py").read_text()
            self.assertIn("exec(code)", text)
            self.assertIn("pickle.loads(blob)", text)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_fix_with_rule_subset_only_applies_those(self):
        tmp, proj = copy_fixture()
        try:
            report = Agent(proj, auto_approve=True).fix(rule_ids=["FIX-001"])
            text = (proj / "vulnerable.py").read_text()
            self.assertIn("ast.literal_eval", text)
            self.assertIn("shell=True", text)  # FIX-004 not applied
            self.assertEqual(report.files_changed, ["vulnerable.py"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_human_declines_patch(self):
        tmp, proj = copy_fixture()
        try:
            before = (proj / "vulnerable.py").read_text()
            with mock.patch("builtins.input", return_value="n"):
                report = Agent(proj).fix()
            self.assertFalse(report.approved)
            self.assertEqual((proj / "vulnerable.py").read_text(), before)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_human_accepts_patch(self):
        tmp, proj = copy_fixture()
        try:
            with mock.patch("builtins.input", return_value="y"):
                report = Agent(proj).fix()
            self.assertTrue(report.approved)
            self.assertIn("vulnerable.py", report.files_changed)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestAgentRun(unittest.TestCase):
    def test_run_task_applies_matching_rule(self):
        tmp, proj = copy_fixture()
        try:
            report = Agent(proj, auto_approve=True).run("replace eval with something safe")
            text = (proj / "vulnerable.py").read_text()
            self.assertIn("ast.literal_eval", text)
            self.assertIn("shell=True", text)  # unrelated rule not applied
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_run_target_single_file(self):
        tmp, proj = copy_fixture()
        try:
            report = Agent(proj, auto_approve=True).run(
                "fix security issues", target="clean.py")
            self.assertEqual(report.files_changed, [])
            self.assertEqual(report.files_scanned, 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_step_limit_is_enforced(self):
        tmp, proj = copy_fixture()
        try:
            report = Agent(proj, max_steps=1, auto_approve=True).fix()
            self.assertIn("Step limit", report.error)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_path_escape_target_is_blocked(self):
        tmp, proj = copy_fixture()
        try:
            report = Agent(proj, auto_approve=True).run("fix", target="../outside.py")
            self.assertIn("escapes", report.error)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_action_log_is_written(self):
        tmp, proj = copy_fixture()
        try:
            agent = Agent(proj, auto_approve=True)
            agent.fix()
            log = proj / ".agentseeker" / "log.jsonl"
            self.assertTrue(log.exists())
            self.assertGreaterEqual(len(log.read_text().splitlines()), 3)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_report_summary_mentions_counts(self):
        tmp, proj = copy_fixture()
        try:
            report = Agent(proj, auto_approve=True).fix()
            summary = report.summary()
            self.assertIn("Files scanned:", summary)
            self.assertIn("Findings:", summary)
            self.assertIn("Tests ran:", summary)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

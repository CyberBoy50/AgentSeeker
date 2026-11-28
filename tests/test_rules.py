"""Tests for the deterministic fix rules."""

import unittest

from agentseeker.rules import (
    RULE_MAP, RULES, apply_rules, scan_source,
)


class TestEvalRule(unittest.TestCase):
    def test_eval_replaced_with_literal_eval(self):
        result = apply_rules("x = eval(user_input)\n", "a.py", ["FIX-001"])
        self.assertIn("ast.literal_eval(user_input)", result.new_source)
        self.assertNotIn(" = eval(", result.new_source)
        self.assertTrue(result.changed)

    def test_eval_adds_ast_import(self):
        result = apply_rules("x = eval('1')\n", "a.py", ["FIX-001"])
        self.assertIn("import ast", result.new_source)

    def test_eval_does_not_duplicate_ast_import(self):
        result = apply_rules("import ast\nx = eval('1')\n", "a.py", ["FIX-001"])
        self.assertEqual(result.new_source.count("import ast"), 1)

    def test_no_eval_no_change(self):
        result = apply_rules("x = 1 + 2\n", "a.py", ["FIX-001"])
        self.assertFalse(result.changed)
        self.assertEqual(result.new_source, "x = 1 + 2\n")


class TestExecRule(unittest.TestCase):
    def test_exec_is_finding_only(self):
        result = apply_rules("exec(code)\n", "a.py", ["FIX-002"])
        self.assertFalse(result.changed)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "FIX-002")
        self.assertFalse(result.findings[0].auto_fix)


class TestOsSystemRule(unittest.TestCase):
    def test_os_system_replaced(self):
        result = apply_rules('os.system("ls -la")\n', "a.py", ["FIX-003"])
        self.assertIn('subprocess.run(shlex.split("ls -la"), check=True)', result.new_source)
        self.assertIn("import subprocess", result.new_source)
        self.assertIn("import shlex", result.new_source)

    def test_os_system_finding_recorded(self):
        result = apply_rules('os.system(cmd)\n', "a.py", ["FIX-003"])
        self.assertEqual(result.findings[0].rule_id, "FIX-003")
        self.assertEqual(result.findings[0].line, 1)


class TestShellTrueRule(unittest.TestCase):
    def test_shell_true_becomes_false(self):
        src = 'subprocess.run(["ls"], shell=True)\n'
        result = apply_rules(src, "a.py", ["FIX-004"])
        self.assertIn("shell=False", result.new_source)
        self.assertNotIn("shell=True", result.new_source)


class TestPickleRule(unittest.TestCase):
    def test_pickle_load_finding_only(self):
        result = apply_rules("data = pickle.load(f)\n", "a.py", ["FIX-005"])
        self.assertFalse(result.changed)
        self.assertEqual(result.findings[0].rule_id, "FIX-005")
        self.assertFalse(result.findings[0].auto_fix)

    def test_pickle_loads_flagged_too(self):
        result = apply_rules("data = pickle.loads(blob)\n", "a.py", ["FIX-005"])
        self.assertEqual(len(result.findings), 1)


class TestBareExceptRule(unittest.TestCase):
    def test_bare_except_becomes_exception(self):
        src = "try:\n    f()\nexcept:\n    pass\n"
        result = apply_rules(src, "a.py", ["FIX-006"])
        self.assertIn("except Exception:", result.new_source)
        self.assertNotIn("\nexcept:\n", result.new_source)

    def test_named_except_untouched(self):
        src = "try:\n    f()\nexcept ValueError:\n    pass\n"
        result = apply_rules(src, "a.py", ["FIX-006"])
        self.assertFalse(result.changed)


class TestYamlRule(unittest.TestCase):
    def test_yaml_load_becomes_safe_load(self):
        result = apply_rules("cfg = yaml.load(text)\n", "a.py", ["FIX-007"])
        self.assertIn("yaml.safe_load(text)", result.new_source)


class TestWeakHashRule(unittest.TestCase):
    def test_md5_becomes_sha256(self):
        result = apply_rules("h = hashlib.md5(data).hexdigest()\n", "a.py", ["FIX-008"])
        self.assertIn("hashlib.sha256(data)", result.new_source)

    def test_sha1_becomes_sha256(self):
        result = apply_rules("h = hashlib.sha1(data).hexdigest()\n", "a.py", ["FIX-008"])
        self.assertIn("hashlib.sha256(data)", result.new_source)

    def test_sha256_untouched(self):
        result = apply_rules("h = hashlib.sha256(data).hexdigest()\n", "a.py", ["FIX-008"])
        self.assertFalse(result.changed)


class TestVerifyFalseRule(unittest.TestCase):
    def test_verify_false_becomes_true(self):
        result = apply_rules("requests.get(url, verify=False)\n", "a.py", ["FIX-009"])
        self.assertIn("verify=True", result.new_source)


class TestHardcodedSecretRule(unittest.TestCase):
    def test_password_moved_to_env(self):
        result = apply_rules('password = "hunter2"\n', "a.py", ["FIX-010"])
        self.assertIn('password = os.environ.get("PASSWORD", "")', result.new_source)
        self.assertIn("import os", result.new_source)
        self.assertNotIn("hunter2", result.new_source)

    def test_api_key_moved_to_env(self):
        result = apply_rules("api_key = 'abc123'\n", "a.py", ["FIX-010"])
        self.assertIn('os.environ.get("API_KEY", "")', result.new_source)

    def test_non_secret_assignment_untouched(self):
        result = apply_rules('username = "cyber"\n', "a.py", ["FIX-010"])
        self.assertFalse(result.changed)


class TestIntInputRule(unittest.TestCase):
    def test_int_input_wrapped_in_try(self):
        result = apply_rules('age = int(input("Age: "))\n', "a.py", ["FIX-011"])
        self.assertIn("try:", result.new_source)
        self.assertIn("except ValueError:", result.new_source)
        self.assertIn('age = int(input("Age: "))', result.new_source)
        self.assertIn("age = 0", result.new_source)

    def test_plain_input_not_wrapped_by_fix011(self):
        result = apply_rules('name = input("Name: ")\n', "a.py", ["FIX-011"])
        self.assertFalse(result.changed)


class TestAssertRule(unittest.TestCase):
    def test_assert_becomes_value_error(self):
        result = apply_rules('assert n > 0, "n must be positive"\n', "a.py", ["FIX-012"])
        self.assertIn("if not (n > 0):", result.new_source)
        self.assertIn('raise ValueError("n must be positive")', result.new_source)
        self.assertNotIn("assert", result.new_source)


class TestBareInputRule(unittest.TestCase):
    def test_bare_input_is_finding_only(self):
        result = apply_rules('name = input("Name: ")\n', "a.py", ["FIX-013"])
        self.assertFalse(result.changed)
        self.assertEqual(result.findings[0].rule_id, "FIX-013")


class TestApplyRules(unittest.TestCase):
    def test_all_rules_run_by_default(self):
        src = "x = eval(y)\ntry:\n    f()\nexcept:\n    pass\n"
        result = apply_rules(src, "a.py")
        self.assertIn("ast.literal_eval", result.new_source)
        self.assertIn("except Exception:", result.new_source)
        self.assertEqual(len(result.findings), 2)

    def test_rule_subset_only(self):
        src = "x = eval(y)\ntry:\n    f()\nexcept:\n    pass\n"
        result = apply_rules(src, "a.py", ["FIX-001"])
        self.assertIn("ast.literal_eval", result.new_source)
        self.assertIn("except:", result.new_source)  # FIX-006 not applied

    def test_rule_registry_has_thirteen_rules(self):
        self.assertEqual(len(RULES), 13)
        self.assertEqual(len(RULE_MAP), 13)

    def test_scan_source_does_not_change_text(self):
        src = "x = eval(y)\n"
        findings = scan_source(src, "a.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "FIX-001")


if __name__ == "__main__":
    unittest.main()

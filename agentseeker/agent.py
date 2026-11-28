"""The AgentSeeker agent: a bounded, logged, rule-driven loop.

The loop mirrors the minimal-agent idea from mini-swe-agent — a small
core, a linear history of steps, actions executed one at a time — but
there is no language model here. Each step is a deterministic operation
(chosen by keyword matching on the task), every proposed change is shown
as a diff, and nothing is written without human approval unless the user
passed ``--yes`` explicitly.

Steps (hard limit, default 10):
  1. Discover Python files in the project.
  2. Select rules from the task description (or all rules for `fix`).
  3. Propose patches (diffs) per file.
  4. Human approval (interactive prompt, unless --yes / --dry-run).
  5. Apply approved patches.
  6. Syntax-check changed files.
  7. Run the project's test suite.
  8. Report.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

from .guardrails import ActionLog, GuardrailError, ProjectGuard
from .patch import apply_text, make_diff
from .rules import RULE_MAP, apply_rules

DEFAULT_MAX_STEPS = 10

# Keywords in a task description -> rule ids they select.
TASK_KEYWORDS = {
    "eval": ["FIX-001"],
    "exec": ["FIX-002"],
    "os.system": ["FIX-003"], "shell": ["FIX-003", "FIX-004"],
    "subprocess": ["FIX-004"],
    "pickle": ["FIX-005"],
    "except": ["FIX-006"], "error handling": ["FIX-006", "FIX-011"],
    "yaml": ["FIX-007"],
    "md5": ["FIX-008"], "sha1": ["FIX-008"], "hash": ["FIX-008"],
    "verify": ["FIX-009"], "tls": ["FIX-009"], "ssl": ["FIX-009"],
    "password": ["FIX-010"], "secret": ["FIX-010"], "credential": ["FIX-010"],
    "hardcoded": ["FIX-010"],
    "input": ["FIX-011", "FIX-013"], "validation": ["FIX-011", "FIX-012", "FIX-013"],
    "validate": ["FIX-011", "FIX-012", "FIX-013"],
    "assert": ["FIX-012"],
    "security": None,   # None = all rules
    "fix": None,
    "vulnerab": None,
}

ALL_RULE_IDS = list(RULE_MAP)


def select_rules(task: str) -> list[str]:
    """Pick rule ids from task keywords; all rules if security/fix-like or no match."""
    lowered = task.lower()
    selected: list[str] = []
    for keyword, rule_ids in TASK_KEYWORDS.items():
        if keyword in lowered:
            if rule_ids is None:
                return ALL_RULE_IDS
            for rid in rule_ids:
                if rid not in selected:
                    selected.append(rid)
    if not selected:
        # No keyword matched: fall back to the full safe-fix set, like `fix`.
        return ALL_RULE_IDS
    return selected


@dataclass
class Report:
    task: str
    steps_used: int = 0
    files_scanned: int = 0
    files_changed: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    tests: dict = field(default_factory=dict)
    approved: bool = False
    dry_run: bool = False
    diffs: list[str] = field(default_factory=list)
    error: str = ""

    def summary(self) -> str:
        lines = [
            f"AgentSeeker report — task: {self.task!r}",
            f"Steps used: {self.steps_used}",
            f"Files scanned: {self.files_scanned}",
            f"Files changed: {len(self.files_changed)}"
            + (f" ({', '.join(self.files_changed)})" if self.files_changed else ""),
            f"Findings: {len(self.findings)}",
        ]
        for f in self.findings:
            lines.append(f"  - {f['rule_id']} {f['file']}:{f['line']} {f['message']}"
                         + (" [auto-fixed]" if f["auto_fix"] else " [needs human]"))
        if self.tests:
            lines.append(f"Tests ran: {self.tests.get('ran')}, passed: {self.tests.get('passed')}")
            if self.tests.get("stderr"):
                lines.append("Test output (tail):")
                lines.append("\n".join(self.tests["stderr"].splitlines()[-5:]))
        if self.error:
            lines.append(f"ERROR: {self.error}")
        if self.dry_run:
            lines.append("Dry run: no files were changed.")
        return "\n".join(lines)


class Agent:
    def __init__(self, project_dir: str | Path, max_steps: int = DEFAULT_MAX_STEPS,
                 dry_run: bool = False, auto_approve: bool = False,
                 log_path: str | Path | None = None):
        self.guard = ProjectGuard(project_dir)
        self.max_steps = max_steps
        self.dry_run = dry_run
        self.auto_approve = auto_approve
        self.log = ActionLog(log_path or (self.guard.root / ".agentseeker" / "log.jsonl"))
        self.step = 0

    # -- loop helpers ----------------------------------------------------
    def _next_step(self, action: str, detail: str = "") -> None:
        self.step += 1
        if self.step > self.max_steps:
            raise GuardrailError(f"Step limit reached ({self.max_steps}); stopping.")
        self.log.record(self.step, action, detail)

    # -- main entry points ----------------------------------------------
    def run(self, task: str, target: str | None = None) -> Report:
        """Run the bounded loop for a free-form task description."""
        report = Report(task=task, dry_run=self.dry_run)
        try:
            rule_ids = select_rules(task)
            self._next_step("plan", f"task={task!r} rules={rule_ids}")
            files = self._discover(target)
            report.files_scanned = len(files)
            self._next_step("discover", f"{len(files)} python file(s)")

            proposals = self._propose(files, rule_ids)
            report.findings = [f.__dict__ for _p, (_o, _n, r) in proposals
                               for f in r.findings]
            self._next_step("propose", f"{len(proposals)} patch(es), "
                                       f"{len(report.findings)} finding(s)")
            if not proposals:
                report.steps_used = self.step
                return report

            report.diffs = [make_diff(self._rel(p), old, new)
                            for p, (old, new, _f) in proposals]
            approved = self._approve(report)
            report.approved = approved
            if not approved:
                report.steps_used = self.step
                return report

            changed = self._apply(proposals)
            report.files_changed = changed
            self._next_step("apply", f"applied {len(changed)} file(s)")

            self._syntax_check(changed)
            self._next_step("syntax-check", f"{len(changed)} file(s) OK")

            report.tests = self.guard.run_tests()
            self._next_step("run-tests",
                            f"passed={report.tests.get('passed')} "
                            f"ran={report.tests.get('ran')}")
        except GuardrailError as exc:
            report.error = str(exc)
            self.log.record(self.step + 1, "blocked", str(exc), allowed=False)
        report.steps_used = self.step
        return report

    def fix(self, rule_ids: list[str] | None = None, target: str | None = None) -> Report:
        """Security-fix mode: apply the safe-fix rule set to the project."""
        report = Report(task="security fix", dry_run=self.dry_run)
        try:
            ids = rule_ids or ALL_RULE_IDS
            self._next_step("plan", f"fix mode rules={ids}")
            files = self._discover(target)
            report.files_scanned = len(files)
            self._next_step("discover", f"{len(files)} python file(s)")
            proposals = self._propose(files, ids)
            report.findings = [f.__dict__ for _p, (_o, _n, r) in proposals
                               for f in r.findings]
            self._next_step("propose", f"{len(proposals)} patch(es), "
                                       f"{len(report.findings)} finding(s)")
            if not proposals:
                report.steps_used = self.step
                return report
            report.diffs = [make_diff(self._rel(p), old, new)
                            for p, (old, new, _f) in proposals]
            approved = self._approve(report)
            report.approved = approved
            if not approved:
                report.steps_used = self.step
                return report
            changed = self._apply(proposals)
            report.files_changed = changed
            self._next_step("apply", f"applied {len(changed)} file(s)")
            self._syntax_check(changed)
            self._next_step("syntax-check", f"{len(changed)} file(s) OK")
            report.tests = self.guard.run_tests()
            self._next_step("run-tests",
                            f"passed={report.tests.get('passed')} ran={report.tests.get('ran')}")
        except GuardrailError as exc:
            report.error = str(exc)
            self.log.record(self.step + 1, "blocked", str(exc), allowed=False)
        report.steps_used = self.step
        return report

    def scan(self, target: str | None = None) -> Report:
        """Report-only scan: detect findings, change nothing."""
        report = Report(task="scan", dry_run=True)
        files = self._discover(target)
        report.files_scanned = len(files)
        self._next_step("discover", f"{len(files)} python file(s)")
        findings = []
        for path in files:
            source = self.guard.read_file(path)
            for f in apply_rules(source, self._rel(path)).findings:
                findings.append(f.__dict__)
        report.findings = findings
        self._next_step("scan", f"{len(findings)} finding(s)")
        report.steps_used = self.step
        return report

    # -- internals --------------------------------------------------------
    def _rel(self, path: Path) -> str:
        try:
            return str(path.relative_to(self.guard.root))
        except ValueError:
            return str(path)

    def _discover(self, target: str | None) -> list[Path]:
        if target:
            path = self.guard.check_path(target)
            if path.is_file():
                return [path]
            return [p for p in self.guard.list_python_files()
                    if p == path or path in p.parents]
        return self.guard.list_python_files()

    def _propose(self, files: list[Path], rule_ids: list[str]):
        proposals = []
        for path in files:
            rel = self._rel(path)
            if rel.startswith("tests/") or rel.startswith("test_"):
                continue  # never rewrite the project's own tests
            source = self.guard.read_file(path)
            result = apply_rules(source, rel, rule_ids)
            if result.changed:
                proposals.append((path, (source, result.new_source, result)))
        return proposals

    def _approve(self, report: Report) -> bool:
        if self.dry_run:
            return False  # dry run never applies
        if self.auto_approve:
            self._next_step("approve", "auto-approved with --yes")
            return True
        print("\nProposed patches:\n")
        for diff in report.diffs:
            print(diff)
        answer = input("Apply these patches? [y/N] ").strip().lower()
        approved = answer in {"y", "yes"}
        self._next_step("approve", f"human answer={answer!r} approved={approved}")
        return approved

    def _apply(self, proposals) -> list[str]:
        changed = []
        for path, (old, new, _result) in proposals:
            apply_text(path, new)
            changed.append(self._rel(path))
            self.log.record(self.step, "write", self._rel(path))
        return changed

    def _syntax_check(self, rel_paths: list[str]) -> None:
        import py_compile
        for rel in rel_paths:
            path = self.guard.check_path(rel)
            try:
                py_compile.compile(str(path), doraise=True)
            except py_compile.PyCompileError as exc:
                raise GuardrailError(f"Syntax check failed for {rel}: {exc}") from exc

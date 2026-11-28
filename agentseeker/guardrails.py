"""Guardrails: what AgentSeeker is allowed to do, and what it is not.

Allowlist (permitted actions):
  * Read / write files strictly inside the project directory.
  * Run tests with the project interpreter (``python -m unittest``,
    ``python -m pytest``) and ``python -m py_compile`` for syntax checks.
  * Read-only ``git status`` / ``git diff`` for reporting.

Blocklist (never allowed):
  * Any network access (curl, wget, ssh, pip install, socket use).
  * Destructive shell commands (rm -rf, mkfs, dd, shutdown, ...).
  * Files outside the project directory, system files, credentials
    (.env, *.pem, *.key, id_rsa*, .ssh/, .aws/, .gnupg/).
  * Writing secrets or credentials into any file.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path


class GuardrailError(Exception):
    """Raised when a requested action violates a guardrail."""


# Commands that are never allowed, matched on the first token or anywhere
# in the command line (case-insensitive).
BLOCKED_COMMAND_TOKENS = {
    "rm", "curl", "wget", "ssh", "scp", "ftp", "nc", "netcat", "ncat",
    "sudo", "su", "chmod", "chown", "mkfs", "dd", "shutdown", "reboot",
    "kill", "killall", "pkill", "pip", "pip3", "npm", "npx", "apt",
    "apt-get", "brew", "docker", "podman", "telnet", "socat", "rsync",
}

# Substrings that are never allowed anywhere in a command line.
BLOCKED_COMMAND_SUBSTRINGS = (
    "rm -rf", "rm -fr", "> /dev/", "curl ", "wget ", "http://", "https://",
    "| sh", "| bash", "&& curl", "&& wget", "socket", "urllib",
    "requests.get", "requests.post",
)

# Path names that are never touchable, wherever they appear.
BLOCKED_PATH_NAMES = {
    ".env", ".env.local", ".env.production", ".ssh", ".aws", ".gnupg",
    "id_rsa", "id_ed25519", "credentials.json", ".netrc",
}

BLOCKED_PATH_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx")

# System directories that are never inside a project root.
BLOCKED_ROOTS = ("/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys",
                 "/root", "/var")


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ProjectGuard:
    """Enforces the allowlist/blocklist for one project directory."""

    def __init__(self, project_dir: str | os.PathLike):
        self.root = Path(project_dir).expanduser().resolve()
        if not self.root.is_dir():
            raise GuardrailError(f"Project directory does not exist: {self.root}")
        for blocked in BLOCKED_ROOTS:
            if str(self.root) == blocked or str(self.root).startswith(blocked + os.sep):
                raise GuardrailError(f"Refusing to operate on system directory: {self.root}")

    def check_path(self, path: str | os.PathLike) -> Path:
        """Resolve *path* and require it to stay inside the project root.

        Rejects absolute paths outside the root, ``..`` escapes, symlinks
        pointing outside, and blocked credential/system file names.
        """
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        resolved = candidate.resolve()
        if resolved != self.root and self.root not in resolved.parents:
            raise GuardrailError(
                f"Path escapes the project directory: {path!r} -> {resolved}"
            )
        name = resolved.name.lower()
        if name in BLOCKED_PATH_NAMES or name.endswith(BLOCKED_PATH_SUFFIXES):
            raise GuardrailError(f"Blocked file (credentials/system): {path!r}")
        if any(part in BLOCKED_PATH_NAMES for part in resolved.parts):
            raise GuardrailError(f"Blocked path component in: {path!r}")
        return resolved

    def check_command(self, argv: list[str]) -> list[str]:
        """Validate a command against the allowlist. Returns argv unchanged.

        Only the project interpreter running unittest/pytest/py_compile,
        and read-only git status/diff, are permitted.
        """
        if not argv:
            raise GuardrailError("Empty command is not allowed")
        lowered = [a.lower() for a in argv]
        joined = " ".join(argv).lower()
        for bad in BLOCKED_COMMAND_SUBSTRINGS:
            if bad in joined:
                raise GuardrailError(f"Blocked command substring {bad!r} in: {' '.join(argv)}")
        for token in shlex.split(joined):
            if token in BLOCKED_COMMAND_TOKENS:
                raise GuardrailError(f"Blocked command token {token!r} in: {' '.join(argv)}")

        prog = Path(argv[0]).name.lower()
        if prog in {"python", "python3"} or argv[0].endswith("python3"):
            if len(argv) < 3 or argv[1] != "-m":
                raise GuardrailError(
                    "Only 'python -m <module>' invocations are allowed, "
                    f"got: {' '.join(argv)}"
                )
            if argv[2] not in {"unittest", "pytest", "py_compile"}:
                raise GuardrailError(
                    f"Only unittest / pytest / py_compile may run, got module {argv[2]!r}"
                )
            return argv
        if prog == "git":
            if len(argv) < 2 or argv[1] not in {"status", "diff"}:
                raise GuardrailError(
                    "Only read-only 'git status' / 'git diff' are allowed, "
                    f"got: {' '.join(argv)}"
                )
            return argv
        raise GuardrailError(f"Command not on the allowlist: {' '.join(argv)}")

    def run_tests(self, tests_dir: str = "tests", timeout: int = 120) -> dict:
        """Run the project's test suite (unittest, pytest fallback).

        Returns a dict with returncode, stdout, stderr and a pass/fail flag.
        """
        tests_path = self.check_path(tests_dir)
        if not tests_path.is_dir():
            return {"ran": False, "passed": False, "returncode": None,
                    "stdout": "", "stderr": f"No tests directory at {tests_dir!r}"}
        import sys
        argv = [sys.executable, "-m", "unittest", "discover", "-s", str(tests_path), "-v"]
        self.check_command(argv)
        try:
            proc = subprocess.run(argv, cwd=str(self.root), capture_output=True,
                                  text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"ran": True, "passed": False, "returncode": None,
                    "stdout": "", "stderr": f"Test run timed out after {timeout}s"}
        out = proc.stdout + proc.stderr
        passed = proc.returncode == 0
        return {"ran": True, "passed": passed, "returncode": proc.returncode,
                "stdout": proc.stdout, "stderr": proc.stderr, "combined": out}

    def read_file(self, path: str | os.PathLike) -> str:
        resolved = self.check_path(path)
        return resolved.read_text(encoding="utf-8")

    def write_file(self, path: str | os.PathLike, content: str) -> Path:
        resolved = self.check_path(path)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(content, encoding="utf-8")
        return resolved

    def list_python_files(self, exclude_dirs=("__pycache__", ".git", ".venv", "venv")) -> list[Path]:
        found = []
        for path in sorted(self.root.rglob("*.py")):
            if any(part in exclude_dirs for part in path.parts):
                continue
            try:
                self.check_path(path)
            except GuardrailError:
                continue
            found.append(path)
        return found


class ActionLog:
    """Append-only JSONL log of every action the agent takes."""

    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, step: int, action: str, detail: str = "", allowed: bool = True) -> dict:
        entry = {"ts": _utcnow(), "step": step, "action": action,
                 "detail": detail, "allowed": allowed}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                out.append(json.loads(line))
        return out

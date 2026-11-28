"""Deterministic fix rules.

Each rule is a small, reviewable text transformation (or a finding-only
detector) applied to Python source. Rules never guess: a rule fires only
when its exact pattern matches, and every change is shown as a unified
diff before it is applied.

Rule ids:
  FIX-001  eval(x)            -> ast.literal_eval(x)   (safe literal eval)
  FIX-002  exec(...)          -> FINDING ONLY (too dangerous to rewrite)
  FIX-003  os.system(cmd)     -> subprocess.run(shlex.split(cmd), check=True)
  FIX-004  shell=True         -> shell=False
  FIX-005  pickle.load/loads  -> FINDING ONLY (untrusted deserialisation)
  FIX-006  bare except:       -> except Exception:
  FIX-007  yaml.load(x)       -> yaml.safe_load(x)
  FIX-008  hashlib.md5/sha1   -> hashlib.sha256
  FIX-009  verify=False       -> verify=True
  FIX-010  password = "..."   -> os.environ.get("PASSWORD", "")
  FIX-011  x = int(input(..)) -> try/except ValueError wrapper
  FIX-012  assert cond, msg   -> if not cond: raise ValueError(msg)
  FIX-013  input() with no validation note -> FINDING ONLY (needs a human)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Finding:
    rule_id: str
    file: str
    line: int
    message: str
    auto_fix: bool


@dataclass
class RuleResult:
    new_source: str
    findings: list[Finding] = field(default_factory=list)
    changed: bool = False


def _ensure_import(source: str, import_line: str, module: str) -> str:
    """Add ``import_line`` at the top if ``module`` is not imported yet."""
    if re.search(rf"^\s*(import|from)\s+{re.escape(module)}\b", source, re.M):
        return source
    lines = source.splitlines(keepends=True)
    insert_at = 0
    # Keep shebang / encoding comments / docstring at the very top.
    if lines and lines[0].startswith("#!"):
        insert_at = 1
    if insert_at < len(lines) and re.match(r"^#.*coding[:=]", lines[insert_at]):
        insert_at += 1
    lines.insert(insert_at, import_line + "\n")
    return "".join(lines)


def _findings(source: str, pattern: str, rule_id: str, message: str,
              filename: str, auto_fix: bool) -> list[Finding]:
    out = []
    for m in re.finditer(pattern, source, re.M):
        line_no = source.count("\n", 0, m.start()) + 1
        out.append(Finding(rule_id, filename, line_no, message, auto_fix))
    return out


# ---------------------------------------------------------------- rules

def rule_eval(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"\beval\s*\(", "FIX-001", filename,
                         "eval() executes arbitrary code; use ast.literal_eval().", True)
    if not findings:
        return RuleResult(source)
    new = re.sub(r"\beval\s*\(", "ast.literal_eval(", source)
    return RuleResult(_ensure_import(new, "import ast", "ast"), findings, True)


def rule_exec(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"\bexec\s*\(", "FIX-002", filename,
                         "exec() executes arbitrary code — NOT auto-fixed; "
                         "replace with an explicit function call.", False)
    return RuleResult(source, findings, False)


def rule_os_system(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"\bos\.system\s*\(", "FIX-003", filename,
                         "os.system() runs a shell; use subprocess.run() without a shell.", True)
    if not findings:
        return RuleResult(source)

    def repl(m: re.Match) -> str:
        inner = m.group(1).strip()
        return f"subprocess.run(shlex.split({inner}), check=True)"

    new = re.sub(r"\bos\.system\s*\((.*?)\)", repl, source)
    new = _ensure_import(new, "import subprocess", "subprocess")
    new = _ensure_import(new, "import shlex", "shlex")
    return RuleResult(new, findings, True)


def rule_shell_true(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"shell\s*=\s*True", "FIX-004", filename,
                         "shell=True enables shell injection; use shell=False with a list.", True)
    if not findings:
        return RuleResult(source)
    return RuleResult(re.sub(r"shell\s*=\s*True", "shell=False", source), findings, True)


def rule_pickle(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"\bpickle\.(load|loads)\s*\(", "FIX-005", filename,
                         "pickle.load() on untrusted data is code execution — "
                         "NOT auto-fixed; use json or a signed format.", False)
    return RuleResult(source, findings, False)


def rule_bare_except(source: str, filename: str) -> RuleResult:
    pattern = re.compile(r"^(\s*)except\s*:\s*(#.*)?$", re.M)
    findings = []
    for m in pattern.finditer(source):
        line_no = source.count("\n", 0, m.start()) + 1
        findings.append(Finding("FIX-006", filename, line_no,
                                "Bare except: hides KeyboardInterrupt/SystemExit; "
                                "use except Exception:.", True))
    if not findings:
        return RuleResult(source)

    def repl(m: re.Match) -> str:
        comment = m.group(2)
        return f"{m.group(1)}except Exception:{' ' + comment if comment else ''}"

    return RuleResult(pattern.sub(repl, source), findings, True)


def rule_yaml_load(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"\byaml\.load\s*\((?![^)]*Loader)", "FIX-007", filename,
                         "yaml.load() without a Loader can construct arbitrary objects; "
                         "use yaml.safe_load().", True)
    if not findings:
        return RuleResult(source)
    return RuleResult(re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", source), findings, True)


def rule_weak_hash(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"\bhashlib\.(md5|sha1)\s*\(", "FIX-008", filename,
                         "MD5/SHA1 are broken for security use; use hashlib.sha256().", True)
    if not findings:
        return RuleResult(source)
    new = re.sub(r"\bhashlib\.(md5|sha1)\s*\(", "hashlib.sha256(", source)
    return RuleResult(new, findings, True)


def rule_verify_false(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"verify\s*=\s*False", "FIX-009", filename,
                         "verify=False disables TLS certificate checks; use verify=True.", True)
    if not findings:
        return RuleResult(source)
    return RuleResult(re.sub(r"verify\s*=\s*False", "verify=True", source), findings, True)


_SECRET_NAMES = ("password", "passwd", "secret", "api_key", "apikey", "token")

def rule_hardcoded_secret(source: str, filename: str) -> RuleResult:
    pattern = re.compile(
        r"^(\s*)(" + "|".join(_SECRET_NAMES) + r")\s*=\s*([\"'])([^\"']+)\3\s*(#.*)?$", re.M)
    findings = []
    for m in pattern.finditer(source):
        line_no = source.count("\n", 0, m.start()) + 1
        findings.append(Finding("FIX-010", filename, line_no,
                                f"Hardcoded secret in {m.group(2)!r}; read it from the environment.",
                                True))
    if not findings:
        return RuleResult(source)

    def repl(m: re.Match) -> str:
        indent, name = m.group(1), m.group(2)
        comment = m.group(5)
        tail = f"  {comment}" if comment else ""
        return f'{indent}{name} = os.environ.get("{name.upper()}", ""){tail}'

    new = pattern.sub(repl, source)
    return RuleResult(_ensure_import(new, "import os", "os"), findings, True)


def rule_int_input(source: str, filename: str) -> RuleResult:
    pattern = re.compile(
        r"^(\s*)(\w+)\s*=\s*int\(\s*input\((.*?)\)\s*\)\s*(#.*)?$", re.M)
    findings = []
    for m in pattern.finditer(source):
        line_no = source.count("\n", 0, m.start()) + 1
        findings.append(Finding("FIX-011", filename, line_no,
                                "int(input(...)) crashes on non-numeric input; "
                                "wrapped in try/except ValueError.", True))
    if not findings:
        return RuleResult(source)

    def repl(m: re.Match) -> str:
        indent, name, inner = m.group(1), m.group(2), m.group(3)
        comment = m.group(4)
        tail = f"  {comment}" if comment else ""
        return (
            f"{indent}try:\n"
            f"{indent}    {name} = int(input({inner}))\n"
            f"{indent}except ValueError:\n"
            f"{indent}    {name} = 0  # invalid input: fall back to 0{tail}\n"
        )

    return RuleResult(pattern.sub(repl, source), findings, True)


def rule_assert_validation(source: str, filename: str) -> RuleResult:
    pattern = re.compile(r"^(\s*)assert\s+(.+?),\s*([\"'])(.*?)\3\s*(#.*)?$", re.M)
    findings = []
    for m in pattern.finditer(source):
        line_no = source.count("\n", 0, m.start()) + 1
        findings.append(Finding("FIX-012", filename, line_no,
                                "assert is stripped with -O and is not input validation; "
                                "replaced with an explicit ValueError.", True))
    if not findings:
        return RuleResult(source)

    def repl(m: re.Match) -> str:
        indent, cond, quote, msg = m.group(1), m.group(2), m.group(3), m.group(4)
        comment = m.group(5)
        tail = f"  {comment}" if comment else ""
        return f'{indent}if not ({cond}):\n{indent}    raise ValueError({quote}{msg}{quote}){tail}'

    return RuleResult(pattern.sub(repl, source), findings, True)


def rule_bare_input(source: str, filename: str) -> RuleResult:
    findings = _findings(source, r"\binput\s*\(", "FIX-013", filename,
                         "Raw input() with no visible validation — FINDING ONLY; "
                         "a human should decide the validation rules.", False)
    # Only report bare input() lines that are not already handled by FIX-011.
    kept = []
    for f in findings:
        line = source.splitlines()[f.line - 1]
        if "int(input(" not in line:
            kept.append(f)
    return RuleResult(source, kept, False)


RULES = [
    ("FIX-001", "Replace eval() with ast.literal_eval()", rule_eval),
    ("FIX-002", "Flag exec() (finding only)", rule_exec),
    ("FIX-003", "Replace os.system() with subprocess.run()", rule_os_system),
    ("FIX-004", "Replace shell=True with shell=False", rule_shell_true),
    ("FIX-005", "Flag pickle.load() (finding only)", rule_pickle),
    ("FIX-006", "Replace bare except: with except Exception:", rule_bare_except),
    ("FIX-007", "Replace yaml.load() with yaml.safe_load()", rule_yaml_load),
    ("FIX-008", "Replace MD5/SHA1 with SHA-256", rule_weak_hash),
    ("FIX-009", "Replace verify=False with verify=True", rule_verify_false),
    ("FIX-010", "Move hardcoded secrets to environment variables", rule_hardcoded_secret),
    ("FIX-011", "Wrap int(input(...)) in try/except ValueError", rule_int_input),
    ("FIX-012", "Replace assert validation with ValueError", rule_assert_validation),
    ("FIX-013", "Flag raw input() without validation (finding only)", rule_bare_input),
]

RULE_MAP = {rid: fn for rid, _, fn in RULES}


def apply_rules(source: str, filename: str, rule_ids: list[str] | None = None) -> RuleResult:
    """Apply the selected rules (all by default) to one source string."""
    selected = RULES if rule_ids is None else [r for r in RULES if r[0] in rule_ids]
    current = source
    all_findings: list[Finding] = []
    changed = False
    for _rid, _desc, fn in selected:
        result = fn(current, filename)
        current = result.new_source
        all_findings.extend(result.findings)
        changed = changed or result.changed
    return RuleResult(current, all_findings, changed)


def scan_source(source: str, filename: str) -> list[Finding]:
    """Detect findings without changing anything (all rules, report-only)."""
    result = apply_rules(source, filename)
    return result.findings

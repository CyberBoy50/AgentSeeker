# AgentSeeker

A minimal coding agent CLI with guardrails — **deterministic, rule-based,
no LLM, no API keys, no network, Python standard library only**.

> **Honest note:** AgentSeeker is NOT an LLM agent. It does not reason
> freely about code. It runs a bounded loop over a fixed set of explicit,
> reviewable rules (template/regex-based fixes), shows you the exact diff
> before anything is applied, and only touches files inside your project
> directory. If a task needs real reasoning, it will say so in its report
> instead of guessing.

## Inspiration & credit

AgentSeeker is inspired by the *concept* of
**[mini-swe-agent](https://github.com/SWE-agent/mini-swe-agent)** by the
SWE-agent team (Princeton & Stanford) — Copyright (c) 2025 Kilian A.
Lieret and Carlos E. Jimenez, MIT licensed — the minimal AI software
engineering agent whose whole agent class is about 100 lines of Python,
with no tools other than bash and a completely linear message history.

**No code was copied from mini-swe-agent.** AgentSeeker is an original
implementation that takes the same minimal-agent idea (tiny core, linear
step history, one action at a time) and replaces the language model with
deterministic rules and hard guardrails, so it works fully offline with
no model, no API key, and no cost.

If you use the original, please cite the SWE-agent paper:

```bibtex
@inproceedings{yang2024sweagent,
  title={{SWE}-agent: Agent-Computer Interfaces Enable Automated Software Engineering},
  author={John Yang and Carlos E Jimenez and Alexander Wettig and Kilian Lieret
          and Shunyu Yao and Karthik R Narasimhan and Ofir Press},
  booktitle={The Thirty-eighth Annual Conference on Neural Information Processing Systems},
  year={2024},
  url={https://arxiv.org/abs/2405.15793}
}
```

## What it does

- **`agentseeker run "<task>"`** — bounded agent loop (default max 10 steps):
  reads the relevant files, matches the task description to fix rules by
  keyword, proposes a patch as a unified diff, asks for your approval,
  applies it, syntax-checks the result, runs the project's test suite,
  and prints a report with a full action log.
- **`agentseeker fix`** — security-fix mode: applies the built-in set of
  safe code fixes to a local codebase you own.
- **`agentseeker scan`** — report-only: lists every finding, changes nothing.

### Built-in fix rules

| Rule | Pattern | Fix |
|------|---------|-----|
| FIX-001 | `eval(x)` | `ast.literal_eval(x)` |
| FIX-002 | `exec(...)` | Finding only — too dangerous to rewrite automatically |
| FIX-003 | `os.system(cmd)` | `subprocess.run(shlex.split(cmd), check=True)` |
| FIX-004 | `shell=True` | `shell=False` |
| FIX-005 | `pickle.load/loads` | Finding only — untrusted deserialisation is code execution |
| FIX-006 | bare `except:` | `except Exception:` |
| FIX-007 | `yaml.load(x)` | `yaml.safe_load(x)` |
| FIX-008 | `hashlib.md5/sha1` | `hashlib.sha256` |
| FIX-009 | `verify=False` | `verify=True` |
| FIX-010 | `password = "..."` | `os.environ.get("PASSWORD", "")` |
| FIX-011 | `x = int(input(...))` | wrapped in `try/except ValueError` |
| FIX-012 | `assert cond, "msg"` | `if not (cond): raise ValueError("msg")` |
| FIX-013 | raw `input()` | Finding only — a human decides the validation rules |

## Guardrails

Allowlist — the agent may only:

- Read / write files **strictly inside the project directory** (`..`
  escapes, absolute paths outside the project, and symlinks pointing out
  are rejected).
- Run tests via `python -m unittest` / `python -m pytest` / `python -m
  py_compile`, and read-only `git status` / `git diff`.

Blocklist — the agent will never:

- Touch the network (`curl`, `wget`, `ssh`, `pip install`, URLs in
  commands, ...).
- Run destructive commands (`rm -rf`, `dd`, `sudo`, ...).
- Touch system files or credentials (`.env`, `*.pem`, `*.key`, `.ssh/`,
  `.aws/`, `id_rsa`, ...).
- Write secrets into any file.
- Rewrite a project's own test files.

Every action is appended to a JSONL log (default
`<project>/.agentseeker/log.jsonl`). Human approval is required before
any patch is applied, unless you pass `--yes` explicitly. `--dry-run`
shows the diff and changes nothing.

## Install

Python 3.9+ required. No dependencies.

```bash
git clone https://github.com/CyberBoy50/AgentSeeker.git
cd AgentSeeker
pip install -e .
# or run without installing:
python -m agentseeker --help
```

## Usage

```bash
# Report-only scan of a project
agentseeker scan --project /path/to/my-project

# Security-fix mode (asks before applying)
agentseeker fix --project /path/to/my-project

# Preview the patch without applying it
agentseeker fix --project /path/to/my-project --dry-run

# Apply without prompting (still logged)
agentseeker fix --project /path/to/my-project --yes

# Only some rules
agentseeker fix --project /path/to/my-project --rules FIX-001,FIX-003,FIX-008

# Task-driven loop: keywords select the rules
agentseeker run "add input validation to the login form" --project /path/to/my-project
agentseeker run "fix the failing test" --project /path/to/my-project
agentseeker run "fix security issues" --project /path/to/my-project --yes

# Limit the loop and restrict to one file
agentseeker run "replace eval with a safe alternative" --project . --target src/app.py --max-steps 5
```

### Example output

```
AgentSeeker report — task: 'fix security issues'
Steps used: 6
Files scanned: 3
Files changed: 1 (vulnerable.py)
Findings: 13
  - FIX-001 vulnerable.py:18 eval() executes arbitrary code; use ast.literal_eval(). [auto-fixed]
  - FIX-002 vulnerable.py:66 exec() executes arbitrary code — NOT auto-fixed. [needs human]
  ...
Tests ran: True, passed: True
```

## Project layout

```
agentseeker/
├── agentseeker/
│   ├── __init__.py     # version / metadata
│   ├── __main__.py     # python -m agentseeker entry point
│   ├── agent.py        # bounded agent loop + report
│   ├── cli.py          # argparse interface (run / fix / scan)
│   ├── guardrails.py   # allowlist / blocklist / action log
│   ├── patch.py        # unified diff generation
│   └── rules.py        # the 13 deterministic fix rules
├── tests/
│   ├── test_rules.py       # one test group per rule
│   ├── test_guardrails.py  # path + command allowlist, logging
│   ├── test_agent.py       # loop, approval, step limit, dry-run
│   ├── test_cli.py         # CLI flags + diff helper
│   └── fixtures/
│       └── sample_project/ # deliberately vulnerable demo project
│           ├── vulnerable.py
│           ├── clean.py
│           └── tests/test_sample.py
├── README.md
├── LICENSE
└── pyproject.toml
```

## Tests

```bash
python -m unittest discover -s tests -v
```

**81 tests, all passing** (verified 2026-11-28). The suite covers every
rule (including finding-only rules that must *not* auto-fix), every
guardrail (path escapes, credential files, blocked commands), the agent
loop (dry-run, human approve/decline, `--yes`, step limit, single-file
target), and the CLI.

## Limitations (stated plainly)

- Rule-based, not intelligent: it only fixes the patterns in the table
  above. A novel bug, a logic error, or a failing test with an unknown
  cause will be reported, not fixed.
- `exec()` and `pickle.load()` are reported, never rewritten — a human
  must decide the replacement.
- It only works on Python source files.
- It never touches the network, so it cannot fetch dependencies or check
  anything online — that is a deliberate guardrail, not a bug.

## Safety

Only run AgentSeeker on codebases you own or have written permission to
modify. It writes files and runs your test suite; keep your work in git
so any patch can be reviewed and reverted.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 CyberBoy50.

"""AgentSeeker command-line interface.

Usage:
  agentseeker run "<task>" [--project DIR] [--max-steps N] [--dry-run] [--yes]
  agentseeker fix [--project DIR] [--rules FIX-001,FIX-003] [--dry-run] [--yes]
  agentseeker scan [--project DIR]
  agentseeker --version
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .agent import Agent, ALL_RULE_IDS
from .guardrails import GuardrailError
from .rules import RULES


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentseeker",
        description="Minimal deterministic coding agent (rule-based, no LLM, offline).",
    )
    parser.add_argument("--version", action="store_true", help="Print the version and exit.")
    sub = parser.add_subparsers(dest="command")

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--project", default=".", help="Project directory (default: current dir).")
        p.add_argument("--max-steps", type=int, default=10,
                       help="Hard step limit for the agent loop (default: 10).")
        p.add_argument("--dry-run", action="store_true",
                       help="Show the patch diff without applying it.")
        p.add_argument("--yes", action="store_true",
                       help="Approve patches without prompting (still logged).")
        p.add_argument("--log", default=None, help="Action log path (JSONL).")

    run_p = sub.add_parser("run", help="Run the agent loop for a task description.")
    run_p.add_argument("task", help='Task, e.g. "fix the failing test" or "add input validation".')
    run_p.add_argument("--target", default=None,
                       help="Restrict to one file or subdirectory.")
    add_common(run_p)

    fix_p = sub.add_parser("fix", help="Security-fix mode: apply safe code fixes.")
    fix_p.add_argument("--rules", default=None,
                       help="Comma-separated rule ids, e.g. FIX-001,FIX-003 (default: all).")
    fix_p.add_argument("--target", default=None,
                       help="Restrict to one file or subdirectory.")
    add_common(fix_p)

    scan_p = sub.add_parser("scan", help="Report findings without changing anything.")
    scan_p.add_argument("--target", default=None,
                        help="Restrict to one file or subdirectory.")
    scan_p.add_argument("--project", default=".", help="Project directory.")
    scan_p.add_argument("--log", default=None, help="Action log path (JSONL).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.version:
        print(f"agentseeker {__version__}")
        return 0

    if not args.command:
        print("agentseeker: a command is required (run, fix, scan). "
              "Use --help for usage.", file=sys.stderr)
        return 2

    try:
        agent = Agent(args.project, max_steps=getattr(args, "max_steps", 10),
                      dry_run=getattr(args, "dry_run", False),
                      auto_approve=getattr(args, "yes", False),
                      log_path=args.log)
    except GuardrailError as exc:
        print(f"agentseeker: {exc}", file=sys.stderr)
        return 2

    if args.command == "run":
        report = agent.run(args.task, target=args.target)
    elif args.command == "fix":
        rule_ids = None
        if args.rules:
            rule_ids = [r.strip() for r in args.rules.split(",") if r.strip()]
            unknown = [r for r in rule_ids if r not in ALL_RULE_IDS]
            if unknown:
                print(f"agentseeker: unknown rule id(s): {', '.join(unknown)}", file=sys.stderr)
                print(f"Available: {', '.join(ALL_RULE_IDS)}", file=sys.stderr)
                return 2
        report = agent.fix(rule_ids, target=args.target)
    else:  # scan
        report = agent.scan(target=args.target)

    if report.diffs:
        print("\n".join(report.diffs))
    print(report.summary())
    if report.error:
        return 1
    if report.tests and report.tests.get("ran") and not report.tests.get("passed"):
        print("agentseeker: tests did not pass after applying patches.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

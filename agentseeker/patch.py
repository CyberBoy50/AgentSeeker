"""Patch generation (unified diff) and application."""

from __future__ import annotations

import difflib
from pathlib import Path


def make_diff(path: str, old: str, new: str) -> str:
    """Return a unified diff of old -> new for display / review."""
    return "".join(difflib.unified_diff(
        old.splitlines(keepends=True),
        new.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
    ))


def apply_text(path: Path, new_text: str) -> None:
    path.write_text(new_text, encoding="utf-8")

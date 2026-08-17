"""Human-readable drift reports — git-diff-style output for verify.

DEPENDENCY JUSTIFICATION: stdlib only (difflib, json). Part of the integrity
reporting path; must stay dependency-free.
"""

from __future__ import annotations

import difflib
import json
from typing import Any

__all__ = ["render_tool_diff"]


def _pretty(value: Any) -> list[str]:
    """Deterministic pretty-printed lines for a JSON value."""
    return json.dumps(value, indent=2, ensure_ascii=False,
                      sort_keys=True).splitlines()


def render_tool_diff(server: str, tool: str,
                     approved_description: str,
                     approved_schema: dict[str, Any],
                     live_description: str,
                     live_schema: dict[str, Any]) -> str:
    """Render a git-diff-style report of what changed in a drifted tool.

    Shows description and inputSchema sections separately so a reviewer can
    see exactly which part of the tool definition moved.
    """
    lines: list[str] = []
    lines.append(f"--- approved  {server}/{tool}")
    lines.append(f"+++ live      {server}/{tool}")

    if approved_description != live_description:
        lines.append("@@ description @@")
        diff = difflib.unified_diff(
            (approved_description or "").splitlines(),
            (live_description or "").splitlines(),
            fromfile="approved/description",
            tofile="live/description",
            lineterm="",
            n=2,
        )
        lines.extend(diff)

    approved_lines = _pretty(approved_schema)
    live_lines = _pretty(live_schema)
    if approved_lines != live_lines:
        lines.append("@@ inputSchema @@")
        diff = difflib.unified_diff(
            approved_lines,
            live_lines,
            fromfile="approved/inputSchema",
            tofile="live/inputSchema",
            lineterm="",
            n=3,
        )
        lines.extend(diff)

    return "\n".join(lines)

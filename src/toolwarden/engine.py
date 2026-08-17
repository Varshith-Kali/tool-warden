"""Core scan/verify/approve engine — transport-agnostic and unit-testable.

The CLI (``toolwarden.cli``) is a thin wrapper over these functions. Keeping
the logic here means the integrity workflow is fully testable with fake tool
lists and no subprocesses.

DEPENDENCY JUSTIFICATION: stdlib + sibling ToolWarden modules only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from toolwarden.diff import render_tool_diff
from toolwarden.fingerprint import fingerprint_tool
from toolwarden.lockfile import Lockfile, LockfileEntry, utc_now_iso

__all__ = [
    "ToolSnapshot",
    "ServerSnapshot",
    "VerifyResult",
    "ToolStatus",
    "scan_into_lockfile",
    "verify_against_lockfile",
    "approve_tool",
]


@dataclass
class ToolSnapshot:
    """A live tool definition plus its computed fingerprint."""

    name: str
    description: str
    input_schema: dict[str, Any]
    digest: str

    @classmethod
    def from_definition(cls, tool: Any) -> "ToolSnapshot":
        digest = fingerprint_tool(tool)
        # Normalize through the same accessor fingerprint used.
        from toolwarden.fingerprint import ToolDefinition
        definition = ToolDefinition.from_any(tool)
        return cls(
            name=definition.name,
            description=definition.description,
            input_schema=dict(definition.input_schema),
            digest=digest,
        )


@dataclass
class ServerSnapshot:
    """All live tools for one server, or the error that prevented listing."""

    name: str
    tools: list[ToolSnapshot] = field(default_factory=list)
    error: str | None = None


@dataclass
class ToolStatus:
    """Verification outcome for a single tool."""

    server: str
    tool: str
    status: str  # "ok" | "drifted" | "new" | "removed" | "unverifiable"
    diff: str = ""
    detail: str = ""


@dataclass
class VerifyResult:
    """Aggregate verification outcome."""

    statuses: list[ToolStatus] = field(default_factory=list)
    server_errors: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """True only when nothing drifted, nothing is new/unverifiable, and
        every server was reachable. Fail-closed."""
        if self.server_errors:
            return False
        return all(s.status == "ok" for s in self.statuses)

    @property
    def drifted(self) -> list[ToolStatus]:
        return [s for s in self.statuses if s.status == "drifted"]

    @property
    def new(self) -> list[ToolStatus]:
        return [s for s in self.statuses if s.status == "new"]

    @property
    def removed(self) -> list[ToolStatus]:
        return [s for s in self.statuses if s.status == "removed"]


def scan_into_lockfile(lockfile: Lockfile,
                       snapshots: list[ServerSnapshot],
                       approver: str,
                       approve_new: bool = False) -> list[str]:
    """Fold live snapshots into the lockfile.

    By default ``scan`` records fingerprints for *bookkeeping* but does NOT
    silently approve new or drifted tools — those stay flagged until an
    explicit ``approve``. When ``approve_new`` is set (``scan --approve-new``),
    never-before-seen tools are approved in place.

    Returns a list of human-readable change notes.
    """
    notes: list[str] = []
    for snapshot in snapshots:
        if snapshot.error:
            notes.append(f"[skip] {snapshot.name}: {snapshot.error}")
            continue
        for tool in snapshot.tools:
            existing = lockfile.get(snapshot.name, tool.name)
            if existing is None:
                if approve_new:
                    lockfile.set_entry(snapshot.name, tool.name, LockfileEntry(
                        digest=tool.digest,
                        approved_at=utc_now_iso(),
                        approver=approver,
                        description=tool.description,
                        input_schema=tool.input_schema,
                    ))
                    notes.append(f"[approved-new] {snapshot.name}/{tool.name}")
                else:
                    notes.append(f"[new] {snapshot.name}/{tool.name} "
                                 "(not approved; run `toolwarden approve`)")
            elif existing.digest != tool.digest:
                notes.append(f"[drifted] {snapshot.name}/{tool.name} "
                             "(digest changed; run `toolwarden approve`)")
            else:
                notes.append(f"[unchanged] {snapshot.name}/{tool.name}")
    return notes


def verify_against_lockfile(lockfile: Lockfile,
                            snapshots: list[ServerSnapshot]) -> VerifyResult:
    """Compare live snapshots against the lockfile. Fail-closed."""
    result = VerifyResult()
    seen: set[tuple[str, str]] = set()

    for snapshot in snapshots:
        if snapshot.error:
            result.server_errors[snapshot.name] = snapshot.error
            continue
        for tool in snapshot.tools:
            seen.add((snapshot.name, tool.name))
            existing = lockfile.get(snapshot.name, tool.name)
            if existing is None:
                result.statuses.append(ToolStatus(
                    server=snapshot.name, tool=tool.name, status="new",
                    detail="tool not present in lockfile",
                ))
            elif existing.digest == tool.digest:
                result.statuses.append(ToolStatus(
                    server=snapshot.name, tool=tool.name, status="ok",
                ))
            else:
                diff = render_tool_diff(
                    snapshot.name, tool.name,
                    existing.description, existing.input_schema,
                    tool.description, tool.input_schema,
                )
                result.statuses.append(ToolStatus(
                    server=snapshot.name, tool=tool.name, status="drifted",
                    diff=diff,
                    detail=f"digest {existing.digest} -> {tool.digest}",
                ))

    # Tools in the lockfile but absent from the live listing.
    for server, tool, _entry in lockfile.all_entries():
        if (server, tool) not in seen:
            # Only flag removal if that server was reachable (no error).
            if server not in result.server_errors and any(
                s.name == server for s in snapshots
            ):
                result.statuses.append(ToolStatus(
                    server=server, tool=tool, status="removed",
                    detail="approved tool no longer advertised by server",
                ))
    return result


def approve_tool(lockfile: Lockfile, snapshots: list[ServerSnapshot],
                 server: str, tool: str, approver: str) -> str:
    """Approve exactly one tool by name. Returns a note.

    Raises KeyError if the tool is not present in the live snapshots —
    approving requires the tool to actually exist right now (you approve
    what is running, not a stale memory).
    """
    for snapshot in snapshots:
        if snapshot.name != server:
            continue
        for candidate in snapshot.tools:
            if candidate.name == tool:
                lockfile.set_entry(server, tool, LockfileEntry(
                    digest=candidate.digest,
                    approved_at=utc_now_iso(),
                    approver=approver,
                    description=candidate.description,
                    input_schema=candidate.input_schema,
                ))
                return f"[approved] {server}/{tool} @ {candidate.digest}"
    raise KeyError(f"Tool {tool!r} not found on server {server!r}")


"""ToolWarden lockfile — the persistent record of approved tool definitions.

Format (documented in docs/lockfile-format.md): a plain JSON file, one entry
per tool per server, storing the digest, first-approval timestamp, approver,
and the full approved definition (so ``verify`` can render a human-readable
diff without re-contacting anything).

Schema::

    {
      "version": 1,
      "updated_at": "<ISO-8601 UTC>",
      "servers": {
        "<server-name>": {
          "tools": {
            "<tool-name>": {
              "digest": "sha256:<64 hex>",
              "approved_at": "<ISO-8601 UTC>",
              "approver": "<identity string>",
              "description": "<approved description text>",
              "inputSchema": { ... approved schema ... }
            }
          }
        }
      }
    }

DEPENDENCY JUSTIFICATION: stdlib only (json, os, datetime). The lockfile is
part of the integrity path and must remain dependency-free.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__all__ = [
    "LockfileEntry",
    "Lockfile",
    "LockfileError",
    "DEFAULT_LOCKFILE_NAME",
    "utc_now_iso",
]

DEFAULT_LOCKFILE_NAME = "toolwarden.lock.json"
_LOCKFILE_VERSION = 1


class LockfileError(ValueError):
    """Raised for malformed or unreadable lockfiles (fail-closed)."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class LockfileEntry:
    """One approved tool definition."""

    digest: str
    approved_at: str
    approver: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "approved_at": self.approved_at,
            "approver": self.approver,
            "description": self.description,
            "inputSchema": self.input_schema,
        }

    @classmethod
    def from_json(cls, raw: Any, where: str) -> "LockfileEntry":
        if not isinstance(raw, dict):
            raise LockfileError(f"{where}: entry must be an object")
        digest = raw.get("digest")
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise LockfileError(f"{where}: missing or invalid 'digest'")
        schema = raw.get("inputSchema", {})
        if not isinstance(schema, dict):
            raise LockfileError(f"{where}: 'inputSchema' must be an object")
        return cls(
            digest=digest,
            approved_at=str(raw.get("approved_at", "")),
            approver=str(raw.get("approver", "")),
            description=str(raw.get("description", "")),
            input_schema=schema,
        )


class Lockfile:
    """In-memory lockfile with load/save and entry accessors."""

    def __init__(self) -> None:
        # servers[server_name][tool_name] = LockfileEntry
        self.servers: dict[str, dict[str, LockfileEntry]] = {}
        self.updated_at: str = ""

    # -- accessors ---------------------------------------------------------

    def get(self, server: str, tool: str) -> LockfileEntry | None:
        return self.servers.get(server, {}).get(tool)

    def tool_names(self, server: str) -> list[str]:
        return sorted(self.servers.get(server, {}))

    def server_names(self) -> list[str]:
        return sorted(self.servers)

    def set_entry(self, server: str, tool: str, entry: LockfileEntry) -> None:
        self.servers.setdefault(server, {})[tool] = entry

    def remove_tool(self, server: str, tool: str) -> bool:
        tools = self.servers.get(server, {})
        if tool in tools:
            del tools[tool]
            if not tools:
                self.servers.pop(server, None)
            return True
        return False


    # -- (de)serialization ---------------------------------------------------

    def to_json(self) -> dict[str, Any]:
        return {
            "version": _LOCKFILE_VERSION,
            "updated_at": self.updated_at or utc_now_iso(),
            "servers": {
                server: {
                    "tools": {
                        tool: entry.to_json()
                        for tool, entry in sorted(tools.items())
                    }
                }
                for server, tools in sorted(self.servers.items())
            },
        }

    @classmethod
    def from_json(cls, raw: Any, where: str = "<lockfile>") -> "Lockfile":
        if not isinstance(raw, dict):
            raise LockfileError(f"{where}: top level must be an object")
        version = raw.get("version")
        if version != _LOCKFILE_VERSION:
            raise LockfileError(
                f"{where}: unsupported lockfile version {version!r} "
                f"(expected {_LOCKFILE_VERSION})"
            )
        lockfile = cls()
        lockfile.updated_at = str(raw.get("updated_at", ""))
        servers_raw = raw.get("servers", {})
        if not isinstance(servers_raw, dict):
            raise LockfileError(f"{where}: 'servers' must be an object")
        for server_name, server_raw in servers_raw.items():
            if not isinstance(server_raw, dict):
                raise LockfileError(
                    f"{where}: server {server_name!r} must be an object"
                )
            tools_raw = server_raw.get("tools", {})
            if not isinstance(tools_raw, dict):
                raise LockfileError(
                    f"{where}: server {server_name!r} 'tools' must be an object"
                )
            for tool_name, tool_raw in tools_raw.items():
                entry = LockfileEntry.from_json(
                    tool_raw, f"{where}: {server_name}/{tool_name}"
                )
                lockfile.set_entry(server_name, tool_name, entry)
        return lockfile

    # -- file I/O ------------------------------------------------------------

    @classmethod
    def load(cls, path: str | Path) -> "Lockfile":
        path = Path(path)
        if not path.exists():
            return cls()
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise LockfileError(f"Cannot read lockfile {path}: {exc}") from exc
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LockfileError(
                f"Lockfile {path} is not valid JSON: {exc}"
            ) from exc
        return cls.from_json(raw, str(path))

    def save(self, path: str | Path) -> None:
        """Atomic write: temp file in the same directory, then replace."""
        path = Path(path)
        self.updated_at = utc_now_iso()
        payload = json.dumps(self.to_json(), indent=2, ensure_ascii=False) + "\n"
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent), prefix=".toolwarden-lock-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def all_entries(self) -> list[tuple[str, str, LockfileEntry]]:
        out: list[tuple[str, str, LockfileEntry]] = []
        for server in self.server_names():
            for tool in self.tool_names(server):
                entry = self.servers[server][tool]
                out.append((server, tool, entry))
        return out

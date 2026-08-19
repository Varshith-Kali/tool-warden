"""Minimal MCP stdio client — stdlib only.

DEPENDENCY JUSTIFICATION: the scan/verify/approve integrity path must be
trustworthy and auditable, so instead of depending on the full ``mcp`` SDK
(which drags in anyio, httpx, pydantic settings, ...) we implement the tiny
slice of the MCP protocol we actually need: ``initialize`` +
``notifications/initialized`` + ``tools/list`` over newline-delimited
JSON-RPC 2.0 on a child process's stdin/stdout.

This is enough for fingerprinting, keeps the integrity layer dependency-free,
and is fully covered by the end-to-end tests (which run a real subprocess).

Only stdio transport is supported here; configs referencing HTTP/SSE servers
are reported as unsupported by the CLI rather than silently skipped.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
from typing import Any

__all__ = ["McpClientError", "StdioMcpClient", "McpTool"]

_PROTOCOL_VERSION = "2025-06-18"


class McpClientError(RuntimeError):
    """Raised when an MCP server cannot be reached or speaks invalid MCP.

    Fail-closed: any transport-level failure surfaces as this error and the
    CLI treats the affected server's tools as unverifiable (non-zero exit).
    """


class McpTool:
    """A tool definition as returned by ``tools/list``."""

    __slots__ = ("name", "description", "input_schema", "raw")

    def __init__(self, raw: dict[str, Any]):
        self.raw = raw
        self.name = str(raw.get("name", ""))
        self.description = str(raw.get("description") or "")
        schema = raw.get("inputSchema")
        self.input_schema = schema if isinstance(schema, dict) else {}

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


class StdioMcpClient:
    """Context-managed MCP client speaking JSON-RPC 2.0 over stdio.

    Usage::

        with StdioMcpClient("npx", ["-y", "@some/server"]) as client:
            tools = client.list_tools()
    """

    def __init__(self, command: str, args: list[str] | None = None,
                 env: dict[str, str] | None = None,
                 cwd: str | None = None, timeout: float = 30.0):
        self.command = command
        self.args = list(args or [])
        self.env = env
        self.cwd = cwd
        self.timeout = timeout
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 0
        self._lock = threading.Lock()
        self._responses: "queue.Queue[dict[str, Any]]" = queue.Queue()
        self._reader: threading.Thread | None = None

    # -- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "StdioMcpClient":
        self.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def start(self) -> None:
        child_env = dict(os.environ)
        if self.env:
            child_env.update(self.env)
        try:
            self._proc = subprocess.Popen(
                [self.command, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=child_env,
                cwd=self.cwd,
                bufsize=1,
            )
        except OSError as exc:
            raise McpClientError(
                f"Failed to start MCP server {self.command!r}: {exc}"
            ) from exc
        self._reader = threading.Thread(
            target=self._read_loop, daemon=True, name="tw-mcp-reader"
        )
        self._reader.start()
        self._initialize()

    def close(self) -> None:
        proc = self._proc
        if proc is None:
            return
        self._proc = None
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass
        # Reap the child: give it a moment to exit on stdin EOF, then kill.
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass

    # -- transport ---------------------------------------------------------

    def _read_loop(self) -> None:
        assert self._proc and self._proc.stdout
        try:
            for line in self._proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue  # non-JSON banner noise from the server
                if isinstance(message, dict) and "id" in message and (
                    "result" in message or "error" in message
                ):
                    self._responses.put(message)
        except Exception:  # pragma: no cover - defensive
            pass

    def _send(self, message: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.stdin.closed:
            raise McpClientError("MCP server process is not running")
        try:
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
        except OSError as exc:
            raise McpClientError(f"Write to MCP server failed: {exc}") from exc

    def _request(self, method: str, params: dict[str, Any] | None = None,
                 ) -> dict[str, Any]:
        with self._lock:
            self._next_id += 1
            request_id = self._next_id
        self._send({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params or {},
        })
        try:
            response = self._responses.get(timeout=self.timeout)
        except queue.Empty:
            raise McpClientError(
                f"MCP server did not answer {method!r} within "
                f"{self.timeout:.0f}s"
            ) from None
        if response.get("id") != request_id:
            raise McpClientError(
                f"MCP server returned a mismatched response id for {method!r}"
            )
        if "error" in response:
            error = response["error"]
            message = error.get("message", str(error)) if isinstance(
                error, dict) else str(error)
            raise McpClientError(
                f"MCP server error on {method!r}: {message}"
            )
        result = response.get("result")
        return result if isinstance(result, dict) else {}

    # -- protocol ----------------------------------------------------------

    def _initialize(self) -> None:
        params = {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "toolwarden", "version": "1.0.0"},
        }
        self._request("initialize", params)
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def list_tools(self) -> list[McpTool]:
        """Fetch the full tool list (handles pagination cursors)."""
        tools: list[McpTool] = []
        cursor: str | None = None
        while True:
            params: dict[str, Any] = {}
            if cursor:
                params["cursor"] = cursor
            result = self._request("tools/list", params)
            raw_tools = result.get("tools")
            if not isinstance(raw_tools, list):
                raise McpClientError(
                    "MCP server returned a malformed tools/list result"
                )
            for raw in raw_tools:
                if isinstance(raw, dict):
                    tools.append(McpTool(raw))
            cursor = result.get("nextCursor")
            if not isinstance(cursor, str) or not cursor:
                break
        return tools

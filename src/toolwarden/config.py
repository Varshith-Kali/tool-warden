"""MCP configuration discovery and parsing.

Supported formats:
  * Claude Desktop: ``claude_desktop_config.json`` with a top-level
    ``mcpServers`` object (``command``/``args``/``env`` per server).
  * Generic ``.mcp.json`` (project-local): top-level ``mcpServers`` object,
    same shape, plus optional ``type`` field ("stdio" default, "sse"/"http"
    reported as unsupported by the integrity CLI).

Both formats are plain JSON so a human can inspect them without tooling.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "McpServerConfig",
    "ConfigError",
    "load_config_file",
    "discover_config",
    "default_claude_config_path",
]


class ConfigError(ValueError):
    """Raised for malformed MCP configuration files (fail-closed)."""


@dataclass
class McpServerConfig:
    """One configured MCP server."""

    name: str
    transport: str  # "stdio" | "sse" | "http"
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""
    source_file: str = ""

    @property
    def is_stdio(self) -> bool:
        return self.transport == "stdio"


def _parse_server(name: str, raw: Any, source_file: str) -> McpServerConfig:
    if not isinstance(raw, dict):
        raise ConfigError(
            f"Server {name!r} in {source_file}: expected an object, "
            f"got {type(raw).__name__}"
        )
    transport = str(raw.get("type", "stdio")).lower()
    if transport not in ("stdio", "sse", "http", "streamable-http", "streamable_http"):
        raise ConfigError(
            f"Server {name!r} in {source_file}: unknown transport {transport!r}"
        )
    if transport in ("sse", "http", "streamable-http", "streamable_http"):
        return McpServerConfig(
            name=name,
            transport="http" if transport in ("http", "streamable-http",
                                              "streamable_http") else "sse",
            url=str(raw.get("url", "")),
            source_file=source_file,
        )
    command = raw.get("command")
    if not isinstance(command, str) or not command:
        raise ConfigError(
            f"Server {name!r} in {source_file}: stdio server requires a "
            "'command' string"
        )
    args = raw.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ConfigError(
            f"Server {name!r} in {source_file}: 'args' must be a list of strings"
        )
    env = raw.get("env", {})
    if not isinstance(env, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in env.items()
    ):
        raise ConfigError(
            f"Server {name!r} in {source_file}: 'env' must be a string map"
        )
    return McpServerConfig(
        name=name,
        transport="stdio",
        command=command,
        args=list(args),
        env=dict(env),
        source_file=source_file,
    )


def load_config_file(path: str | Path) -> list[McpServerConfig]:
    """Parse one MCP config file into server configs.

    Accepts either the Claude Desktop shape (``{"mcpServers": {...}}``) or a
    bare server map; both are common in the wild.
    """
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Cannot read config file {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Config file {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Config file {path}: top level must be an object")
    servers_raw = data.get("mcpServers", data)
    if not isinstance(servers_raw, dict):
        raise ConfigError(
            f"Config file {path}: 'mcpServers' must be an object"
        )
    servers = [
        _parse_server(name, raw, str(path)) for name, raw in servers_raw.items()
    ]
    return servers


def default_claude_config_path() -> Path | None:
    """Locate the platform-default Claude Desktop config, if present."""
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", "")) / "Claude"
    else:
        base = Path.home() / "Library" / "Application Support" / "Claude"
        if not base.exists():  # Linux XDG fallback
            base = Path(os.environ.get("XDG_CONFIG_HOME",
                                       Path.home() / ".config")) / "Claude"
    candidate = base / "claude_desktop_config.json"
    return candidate if candidate.exists() else None


def discover_config(explicit: str | Path | None = None,
                    start_dir: str | Path | None = None) -> Path:
    """Resolve which config file to use.

    Priority: explicit path > ./.mcp.json > walk up for .mcp.json >
    Claude Desktop default. Raises ConfigError when nothing is found.
    """
    if explicit:
        path = Path(explicit)
        if not path.exists():
            raise ConfigError(f"Config file not found: {path}")
        return path
    here = Path(start_dir or Path.cwd()).resolve()
    for directory in [here, *here.parents]:
        candidate = directory / ".mcp.json"
        if candidate.exists():
            return candidate
    claude = default_claude_config_path()
    if claude:
        return claude
    raise ConfigError(
        "No MCP configuration found. Pass --config, create a .mcp.json in "
        "your project, or configure Claude Desktop."
    )

"""Shared pytest fixtures for ToolWarden tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fake_server_script() -> Path:
    """Path to a stdlib-only fake MCP stdio server used by e2e tests."""
    return FIXTURES / "fake_mcp_server.py"


@pytest.fixture
def make_config(tmp_path, fake_server_script):
    """Factory: write a .mcp.json pointing at the fake server.

    The fake server reads its tool list from a JSON file passed as its first
    argument, so tests can mutate the advertised tools between invocations.
    """
    def _make(tools: list[dict], name: str = "fake") -> Path:
        tools_file = tmp_path / f"{name}_tools.json"
        tools_file.write_text(json.dumps(tools), encoding="utf-8")
        config = {
            "mcpServers": {
                name: {
                    "command": sys.executable,
                    "args": [str(fake_server_script), str(tools_file)],
                }
            }
        }
        config_path = tmp_path / ".mcp.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        return config_path
    return _make


SAMPLE_TOOL = {
    "name": "get_weather",
    "description": "Get the current weather for a city.",
    "inputSchema": {
        "type": "object",
        "properties": {"city": {"type": "string"}},
        "required": ["city"],
    },
}


@pytest.fixture
def sample_tool() -> dict:
    return json.loads(json.dumps(SAMPLE_TOOL))

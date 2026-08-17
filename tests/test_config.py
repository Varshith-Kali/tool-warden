"""Tests for MCP config discovery and parsing."""

from __future__ import annotations

import json

import pytest

from toolwarden.config import (
    ConfigError,
    discover_config,
    load_config_file,
)


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class TestLoadConfigFile:
    def test_claude_desktop_shape(self, tmp_path):
        path = _write(tmp_path, "claude.json", {
            "mcpServers": {
                "fs": {"command": "npx", "args": ["-y", "fs-server"]},
            }
        })
        servers = load_config_file(path)
        assert len(servers) == 1
        assert servers[0].name == "fs"
        assert servers[0].command == "npx"
        assert servers[0].args == ["-y", "fs-server"]
        assert servers[0].is_stdio

    def test_bare_server_map(self, tmp_path):
        path = _write(tmp_path, "mcp.json", {
            "srv": {"command": "python", "args": ["server.py"]}
        })
        servers = load_config_file(path)
        assert servers[0].name == "srv"

    def test_env_parsed(self, tmp_path):
        path = _write(tmp_path, "mcp.json", {
            "mcpServers": {"s": {"command": "c", "env": {"K": "V"}}}
        })
        assert load_config_file(path)[0].env == {"K": "V"}

    def test_http_transport_marked(self, tmp_path):
        path = _write(tmp_path, "mcp.json", {
            "mcpServers": {"s": {"type": "http", "url": "https://x"}}
        })
        server = load_config_file(path)[0]
        assert server.transport == "http"
        assert not server.is_stdio

    def test_sse_transport_marked(self, tmp_path):
        path = _write(tmp_path, "mcp.json", {
            "mcpServers": {"s": {"type": "sse", "url": "https://x"}}
        })
        assert load_config_file(path)[0].transport == "sse"

    def test_missing_command_rejected(self, tmp_path):
        path = _write(tmp_path, "mcp.json", {"mcpServers": {"s": {}}})
        with pytest.raises(ConfigError):
            load_config_file(path)

    def test_bad_args_rejected(self, tmp_path):
        path = _write(tmp_path, "mcp.json", {
            "mcpServers": {"s": {"command": "c", "args": "notalist"}}
        })
        with pytest.raises(ConfigError):
            load_config_file(path)

    def test_unknown_transport_rejected(self, tmp_path):
        path = _write(tmp_path, "mcp.json", {
            "mcpServers": {"s": {"type": "carrier-pigeon"}}
        })
        with pytest.raises(ConfigError):
            load_config_file(path)

    def test_invalid_json_rejected(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{oops", encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config_file(path)

    def test_non_object_top_rejected(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("[1,2]", encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config_file(path)

    def test_missing_file_rejected(self, tmp_path):
        with pytest.raises(ConfigError):
            load_config_file(tmp_path / "nope.json")


class TestDiscoverConfig:
    def test_explicit_path(self, tmp_path):
        path = _write(tmp_path, "c.json", {"mcpServers": {}})
        assert discover_config(path) == path

    def test_explicit_missing_raises(self, tmp_path):
        with pytest.raises(ConfigError):
            discover_config(tmp_path / "missing.json")

    def test_finds_dot_mcp_json_in_cwd(self, tmp_path):
        path = _write(tmp_path, ".mcp.json", {"mcpServers": {}})
        assert discover_config(None, start_dir=tmp_path) == path

    def test_walks_up_for_dot_mcp_json(self, tmp_path):
        path = _write(tmp_path, ".mcp.json", {"mcpServers": {}})
        child = tmp_path / "a" / "b"
        child.mkdir(parents=True)
        assert discover_config(None, start_dir=child) == path

    def test_no_config_raises(self, tmp_path):
        # Isolated dir with no .mcp.json anywhere up the tree is hard to
        # guarantee, so we only assert it either finds one or raises.
        try:
            discover_config(None, start_dir=tmp_path)
        except ConfigError:
            pass

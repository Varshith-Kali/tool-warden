#!/usr/bin/env python3
"""Fake MCP stdio server for ToolWarden end-to-end tests.

Speaks newline-delimited JSON-RPC 2.0. Reads its tool list from the JSON
file given as argv[1]. Supports: initialize, notifications/initialized,
tools/list. Stdlib only — no dependencies, deterministic.
"""

from __future__ import annotations

import json
import sys


def main() -> None:
    tools_file = sys.argv[1] if len(sys.argv) > 1 else None
    tools = []
    if tools_file:
        with open(tools_file, encoding="utf-8") as handle:
            tools = json.load(handle)

    def respond(message: dict) -> None:
        sys.stdout.write(json.dumps(message) + "\n")
        sys.stdout.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = request.get("method")
        request_id = request.get("id")
        if method == "initialize":
            respond({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake-mcp", "version": "1.0.0"},
                },
            })
        elif method == "notifications/initialized":
            continue  # notification: no response
        elif method == "tools/list":
            respond({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": tools},
            })
        elif request_id is not None:
            respond({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": f"unknown {method}"},
            })


if __name__ == "__main__":
    main()

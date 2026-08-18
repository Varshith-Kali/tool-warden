"""Tests for the read-only dashboard app (toolwarden ui)."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from toolwarden.audit import AuditLog
from toolwarden.dashboard import create_app
from toolwarden.lockfile import Lockfile, LockfileEntry


def make_lockfile(tmp_path):
    path = tmp_path / "toolwarden.lock.json"
    lockfile = Lockfile()
    lockfile.set_entry("fs", "read_file", LockfileEntry(
        digest="sha256:" + "a" * 64,
        approved_at="2026-01-01T00:00:00Z",
        approver="tester@ci",
        description="Read a file.",
        input_schema={"type": "object"},
    ))
    lockfile.save(path)
    return path


def make_audit(tmp_path, tamper=False):
    path = tmp_path / "toolwarden.audit.jsonl"
    log = AuditLog(path)
    log.append("tool.checked", {"tool": "a"})
    log.append("tool.approved", {"tool": "b"})
    if tamper:
        lines = path.read_text(encoding="utf-8").splitlines()
        raw = json.loads(lines[0])
        raw["event"] = "forged"
        lines[0] = json.dumps(raw)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class TestHealthAndIndex:
    def test_health(self, tmp_path):
        client = TestClient(create_app(tmp_path / "l.json", tmp_path / "a.jsonl"))
        res = client.get("/api/health")
        assert res.status_code == 200
        assert res.json()["status"] == "ok"

    def test_index_is_self_contained_html(self, tmp_path):
        client = TestClient(create_app(tmp_path / "l.json", tmp_path / "a.jsonl"))
        res = client.get("/")
        assert res.status_code == 200
        assert res.headers["content-type"].startswith("text/html")
        # No external assets: no CDN/http references in the page.
        assert "http://" not in res.text and "https://" not in res.text


class TestLockfileApi:
    def test_lists_approved_tools(self, tmp_path):
        lock = make_lockfile(tmp_path)
        client = TestClient(create_app(lock, tmp_path / "a.jsonl"))
        res = client.get("/api/lockfile")
        assert res.status_code == 200
        data = res.json()
        assert data["tool_count"] == 1
        assert data["error"] is None
        tool = data["servers"]["fs"][0]
        assert tool["tool"] == "read_file"
        assert tool["approver"] == "tester@ci"

    def test_missing_lockfile_is_empty_not_error(self, tmp_path):
        client = TestClient(create_app(tmp_path / "nope.json", tmp_path / "a.jsonl"))
        res = client.get("/api/lockfile")
        assert res.status_code == 200
        assert res.json()["tool_count"] == 0

    def test_malformed_lockfile_is_500(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        client = TestClient(create_app(bad, tmp_path / "a.jsonl"))
        res = client.get("/api/lockfile")
        assert res.status_code == 500
        assert res.json()["error"]


class TestAuditApi:
    def test_clean_chain_reports_ok(self, tmp_path):
        audit = make_audit(tmp_path)
        client = TestClient(create_app(tmp_path / "l.json", audit))
        res = client.get("/api/audit")
        assert res.status_code == 200
        data = res.json()
        assert data["ok"] is True
        assert data["record_count"] == 2
        # Newest first.
        assert data["records"][0]["seq"] == 2

    def test_missing_log_reports_absent(self, tmp_path):
        client = TestClient(create_app(tmp_path / "l.json", tmp_path / "nope.jsonl"))
        res = client.get("/api/audit")
        assert res.status_code == 200
        assert res.json()["exists"] is False

    def test_tampered_chain_is_500(self, tmp_path):
        audit = make_audit(tmp_path, tamper=True)
        client = TestClient(create_app(tmp_path / "l.json", audit))
        res = client.get("/api/audit")
        assert res.status_code == 500
        data = res.json()
        assert data["ok"] is False
        assert data["errors"]

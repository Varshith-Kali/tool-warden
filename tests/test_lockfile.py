"""Tests for the lockfile module."""

from __future__ import annotations

import json

import pytest

from toolwarden.lockfile import (
    Lockfile,
    LockfileEntry,
    LockfileError,
    utc_now_iso,
)


def _entry(digest="sha256:" + "a" * 64):
    return LockfileEntry(
        digest=digest,
        approved_at="2026-01-01T00:00:00Z",
        approver="tester@host",
        description="d",
        input_schema={"type": "object"},
    )


class TestRoundTrip:
    def test_save_load_roundtrip(self, tmp_path):
        lockfile = Lockfile()
        lockfile.set_entry("srv", "tool_a", _entry())
        path = tmp_path / "lock.json"
        lockfile.save(path)
        loaded = Lockfile.load(path)
        entry = loaded.get("srv", "tool_a")
        assert entry is not None
        assert entry.digest == "sha256:" + "a" * 64
        assert entry.approver == "tester@host"

    def test_load_missing_returns_empty(self, tmp_path):
        lockfile = Lockfile.load(tmp_path / "nope.json")
        assert lockfile.server_names() == []

    def test_saved_file_is_plain_json(self, tmp_path):
        lockfile = Lockfile()
        lockfile.set_entry("srv", "t", _entry())
        path = tmp_path / "lock.json"
        lockfile.save(path)
        raw = json.loads(path.read_text(encoding="utf-8"))
        assert raw["version"] == 1
        assert "srv" in raw["servers"]
        assert "t" in raw["servers"]["srv"]["tools"]

    def test_save_is_atomic_no_partial(self, tmp_path):
        lockfile = Lockfile()
        lockfile.set_entry("srv", "t", _entry())
        path = tmp_path / "lock.json"
        lockfile.save(path)
        # No leftover temp files.
        leftovers = [p for p in tmp_path.iterdir()
                     if p.name.startswith(".toolwarden-lock-")]
        assert leftovers == []


class TestValidation:
    def test_bad_version_rejected(self):
        with pytest.raises(LockfileError):
            Lockfile.from_json({"version": 99, "servers": {}})

    def test_non_object_top_rejected(self):
        with pytest.raises(LockfileError):
            Lockfile.from_json([1, 2, 3])

    def test_bad_digest_rejected(self):
        with pytest.raises(LockfileError):
            Lockfile.from_json({
                "version": 1,
                "servers": {"s": {"tools": {"t": {"digest": "md5:abc"}}}},
            })

    def test_bad_json_file_rejected(self, tmp_path):
        path = tmp_path / "lock.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(LockfileError):
            Lockfile.load(path)

    def test_non_dict_entry_rejected(self):
        with pytest.raises(LockfileError):
            LockfileEntry.from_json("nope", "where")

    def test_non_dict_schema_rejected(self):
        with pytest.raises(LockfileError):
            LockfileEntry.from_json(
                {"digest": "sha256:" + "b" * 64, "inputSchema": [1]}, "where")


class TestAccessors:
    def test_remove_tool(self):
        lockfile = Lockfile()
        lockfile.set_entry("s", "t", _entry())
        assert lockfile.remove_tool("s", "t") is True
        assert lockfile.get("s", "t") is None
        assert lockfile.server_names() == []
        assert lockfile.remove_tool("s", "t") is False

    def test_all_entries_sorted(self):
        lockfile = Lockfile()
        lockfile.set_entry("b", "z", _entry())
        lockfile.set_entry("a", "y", _entry())
        entries = lockfile.all_entries()
        assert [(s, t) for s, t, _ in entries] == [("a", "y"), ("b", "z")]

    def test_utc_now_iso_format(self):
        stamp = utc_now_iso()
        assert stamp.endswith("Z")
        assert "T" in stamp

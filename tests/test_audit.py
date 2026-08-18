"""Tests for the tamper-evident hash-chained audit log."""

from __future__ import annotations

import json

import pytest

from toolwarden.audit import (
    GENESIS_PREV,
    AuditError,
    AuditLog,
    export_audit_log,
    verify_audit_log,
)


class TestAppendAndChain:
    def test_first_record_uses_genesis_prev(self, tmp_path):
        log = AuditLog(tmp_path / "audit.jsonl")
        record = log.append("tool.checked", {"tool": "t"})
        assert record.seq == 1
        assert record.prev == GENESIS_PREV
        assert record.hash.startswith("sha256:")
        assert len(record.hash) == len("sha256:") + 64

    def test_chain_links_records(self, tmp_path):
        log = AuditLog(tmp_path / "audit.jsonl")
        r1 = log.append("a")
        r2 = log.append("b")
        r3 = log.append("c")
        assert r2.prev == r1.hash
        assert r3.prev == r2.hash
        assert [r.seq for r in (r1, r2, r3)] == [1, 2, 3]

    def test_records_are_one_json_line_each(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        log = AuditLog(path)
        log.append("a", {"k": "v"})
        log.append("b")
        lines = path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        for line in lines:
            raw = json.loads(line)
            assert set(raw) == {"seq", "ts", "event", "data", "prev", "hash"}

    def test_append_rejects_empty_event(self, tmp_path):
        log = AuditLog(tmp_path / "audit.jsonl")
        with pytest.raises(AuditError):
            log.append("")

    def test_reopen_continues_chain(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        AuditLog(path).append("a")
        AuditLog(path).append("b")
        log = AuditLog(path)
        r3 = log.append("c")
        assert r3.seq == 3
        assert verify_audit_log(path).ok

    def test_reopen_refuses_corrupt_log(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        AuditLog(path).append("a")
        path.write_text("not json at all\n", encoding="utf-8")
        with pytest.raises(AuditError, match="corrupt"):
            AuditLog(path)


class TestVerify:
    def _write(self, tmp_path, lines):
        path = tmp_path / "audit.jsonl"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_clean_log_verifies(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        log = AuditLog(path)
        for i in range(5):
            log.append("event", {"i": i})
        result = verify_audit_log(path)
        assert result.ok
        assert len(result.records) == 5

    def test_missing_file_fails(self, tmp_path):
        result = verify_audit_log(tmp_path / "nope.jsonl")
        assert not result.ok
        assert "does not exist" in result.errors[0]

    def test_modified_record_detected(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        log = AuditLog(path)
        log.append("a", {"amount": 1})
        log.append("b")
        lines = path.read_text(encoding="utf-8").splitlines()
        raw = json.loads(lines[0])
        raw["data"]["amount"] = 999  # tamper
        lines[0] = json.dumps(raw)
        result = verify_audit_log(self._write(tmp_path, lines))
        assert not result.ok
        assert "hash mismatch" in result.errors[0]

    def test_deleted_middle_record_detected(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        log = AuditLog(path)
        for name in ("a", "b", "c"):
            log.append(name)
        lines = path.read_text(encoding="utf-8").splitlines()
        del lines[1]  # remove record 2
        result = verify_audit_log(self._write(tmp_path, lines))
        assert not result.ok

    def test_inserted_record_detected(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        log = AuditLog(path)
        log.append("a")
        log.append("b")
        lines = path.read_text(encoding="utf-8").splitlines()
        forged = json.loads(lines[0])
        forged["seq"] = 99
        forged["event"] = "forged"
        lines.insert(1, json.dumps(forged))
        result = verify_audit_log(self._write(tmp_path, lines))
        assert not result.ok

    def test_invalid_json_line_detected(self, tmp_path):
        result = verify_audit_log(self._write(tmp_path, ["{broken"]))
        assert not result.ok
        assert "not valid JSON" in result.errors[0]

    def test_missing_field_detected(self, tmp_path):
        result = verify_audit_log(self._write(
            tmp_path, [json.dumps({"seq": 1, "ts": "t", "event": "e"})]))
        assert not result.ok
        assert "missing field" in result.errors[0]

    def test_bad_seq_type_detected(self, tmp_path):
        result = verify_audit_log(self._write(tmp_path, [json.dumps({
            "seq": "1", "ts": "t", "event": "e", "data": {},
            "prev": GENESIS_PREV, "hash": "sha256:" + "0" * 64})]))
        assert not result.ok
        assert "'seq'" in result.errors[0]


class TestExport:
    def _make_log(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        log = AuditLog(path)
        log.append("tool.checked", {"tool": "a"})
        log.append("tool.approved", {"tool": "b"})
        log.append("tool.checked", {"tool": "c"})
        return path

    def test_export_jsonl_round_trips(self, tmp_path):
        path = self._make_log(tmp_path)
        text = export_audit_log(path)
        lines = text.splitlines()
        assert len(lines) == 3
        assert json.loads(lines[0])["event"] == "tool.checked"

    def test_export_csv_has_header_and_rows(self, tmp_path):
        path = self._make_log(tmp_path)
        text = export_audit_log(path, fmt="csv")
        lines = text.splitlines()
        assert lines[0] == "seq,ts,event,data,prev,hash"
        assert len(lines) == 4

    def test_export_filters_events(self, tmp_path):
        path = self._make_log(tmp_path)
        text = export_audit_log(path, events=["tool.approved"])
        lines = text.splitlines()
        assert len(lines) == 1
        assert json.loads(lines[0])["event"] == "tool.approved"

    def test_export_refuses_tampered_log(self, tmp_path):
        path = self._make_log(tmp_path)
        lines = path.read_text(encoding="utf-8").splitlines()
        raw = json.loads(lines[0])
        raw["event"] = "tampered"
        lines[0] = json.dumps(raw)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with pytest.raises(AuditError, match="refusing to export"):
            export_audit_log(path)

    def test_export_unknown_format_rejected(self, tmp_path):
        path = self._make_log(tmp_path)
        with pytest.raises(AuditError, match="unknown export format"):
            export_audit_log(path, fmt="xml")

    def test_export_empty_filter_yields_empty(self, tmp_path):
        path = self._make_log(tmp_path)
        text = export_audit_log(path, events=["no.such.event"])
        assert text == ""


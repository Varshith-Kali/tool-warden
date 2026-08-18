"""Tamper-evident, hash-chained audit log.

Every event is one JSON line (JSONL). Each record carries the digest of the
previous record, forming a hash chain: altering, inserting, or deleting any
line breaks every subsequent digest and is detected by ``verify``.

Record schema (documented in docs/audit-format.md)::

    {
      "seq": 1,                       # 1-based, strictly increasing
      "ts": "2026-01-01T00:00:00Z",   # ISO-8601 UTC
      "event": "tool.approved",       # dotted event name
      "data": { ... event payload ... },
      "prev": "sha256:<hex>",         # digest of the previous record
                                      # ("sha256:" + 64 zeros for genesis)
      "hash": "sha256:<hex>"          # digest of THIS record:
                                      #   sha256(canonical_json(
                                      #     {seq, ts, event, data, prev}))
    }

The digest input is the RFC 8785 canonical serialization of the record
WITHOUT its own ``hash`` field, so verification is deterministic regardless
of key order or whitespace in the file.

DEPENDENCY JUSTIFICATION: stdlib + toolwarden.canonical (stdlib).
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from toolwarden.canonical import canonicalize_bytes

__all__ = [
    "AuditLog",
    "AuditRecord",
    "AuditVerifyResult",
    "AuditError",
    "verify_audit_log",
    "export_audit_log",
    "GENESIS_PREV",
    "DEFAULT_AUDIT_NAME",
]

DEFAULT_AUDIT_NAME = "toolwarden.audit.jsonl"
GENESIS_PREV = "sha256:" + "0" * 64


class AuditError(ValueError):
    """Raised for malformed audit records (fail-closed)."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record_digest(seq: int, ts: str, event: str, data: dict[str, Any],
                   prev: str) -> str:
    payload = {"seq": seq, "ts": ts, "event": event, "data": data,
               "prev": prev}
    return "sha256:" + hashlib.sha256(
        canonicalize_bytes(payload)).hexdigest()


@dataclass
class AuditRecord:
    """One parsed audit record."""

    seq: int
    ts: str
    event: str
    data: dict[str, Any]
    prev: str
    hash: str

    @classmethod
    def from_line(cls, line: str, line_no: int) -> "AuditRecord":
        where = f"line {line_no}"
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditError(f"{where}: not valid JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise AuditError(f"{where}: record must be a JSON object")
        try:
            seq = raw["seq"]
            ts = raw["ts"]
            event = raw["event"]
            data = raw.get("data", {})
            prev = raw["prev"]
            digest = raw["hash"]
        except KeyError as exc:
            raise AuditError(f"{where}: missing field {exc}") from exc
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            raise AuditError(f"{where}: 'seq' must be a positive integer")
        if not isinstance(ts, str) or not isinstance(event, str):
            raise AuditError(f"{where}: 'ts' and 'event' must be strings")
        if not isinstance(data, dict):
            raise AuditError(f"{where}: 'data' must be an object")
        if not isinstance(prev, str) or not isinstance(digest, str):
            raise AuditError(f"{where}: 'prev' and 'hash' must be strings")
        return cls(seq=seq, ts=ts, event=event, data=data, prev=prev,
                   hash=digest)

    def to_line(self) -> str:
        raw = {"seq": self.seq, "ts": self.ts, "event": self.event,
               "data": self.data, "prev": self.prev, "hash": self.hash}
        return json.dumps(raw, ensure_ascii=False, separators=(",", ":"))

    @property
    def recomputed_hash(self) -> str:
        return _record_digest(self.seq, self.ts, self.event, self.data,
                              self.prev)


class AuditLog:
    """Append-only hash-chained audit log.

    Appends are atomic at the record level: each record is written as one
    line with an fsync so a crash cannot leave a torn chain.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._last_hash: str | None = None
        self._next_seq: int = 1
        if self.path.exists():
            self._recover_tail()

    def _recover_tail(self) -> None:
        """Read the existing log to find the last hash and next seq.

        Fail-closed: a corrupt tail is an error, not something to silently
        continue from (continuing would fork the chain).
        """
        result = verify_audit_log(self.path)
        if not result.ok:
            raise AuditError(
                f"Refusing to append to corrupt audit log {self.path}: "
                f"{result.errors[0] if result.errors else 'unknown error'}")
        if result.records:
            last = result.records[-1]
            self._last_hash = last.hash
            self._next_seq = last.seq + 1

    def append(self, event: str, data: dict[str, Any] | None = None,
               ts: str | None = None) -> AuditRecord:
        """Append one event and return the written record."""
        if not event or not isinstance(event, str):
            raise AuditError("event must be a non-empty string")
        data = data or {}
        prev = self._last_hash or GENESIS_PREV
        record = AuditRecord(
            seq=self._next_seq,
            ts=ts or _utc_now_iso(),
            event=event,
            data=data,
            prev=prev,
            hash="",
        )
        record.hash = record.recomputed_hash
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = record.to_line() + "\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        self._last_hash = record.hash
        self._next_seq += 1
        return record


@dataclass
class AuditVerifyResult:
    """Outcome of verifying a whole log."""

    records: list[AuditRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def verify_audit_log(path: str | Path) -> AuditVerifyResult:
    """Verify the full chain: hashes, prev links, and seq continuity."""
    path = Path(path)
    result = AuditVerifyResult()
    if not path.exists():
        result.errors.append(f"audit log {path} does not exist")
        return result
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        result.errors.append(f"cannot read {path}: {exc}")
        return result

    expected_prev = GENESIS_PREV
    expected_seq = 1
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = AuditRecord.from_line(line, line_no)
        except AuditError as exc:
            result.errors.append(str(exc))
            return result  # cannot trust anything after a parse failure
        if record.seq != expected_seq:
            result.errors.append(
                f"line {line_no}: seq {record.seq} out of order "
                f"(expected {expected_seq})")
        if record.prev != expected_prev:
            result.errors.append(
                f"line {line_no}: prev {record.prev} does not match "
                f"previous record hash {expected_prev}")
        if record.hash != record.recomputed_hash:
            result.errors.append(
                f"line {line_no}: hash mismatch — record was modified "
                f"(stored {record.hash}, recomputed "
                f"{record.recomputed_hash})")
        if result.errors:
            return result
        result.records.append(record)
        expected_prev = record.hash
        expected_seq = record.seq + 1
    return result


def export_audit_log(path: str | Path, fmt: str = "jsonl",
                     events: Iterable[str] | None = None) -> str:
    """Export a verified log as JSONL (default) or CSV.

    Raises AuditError if the chain does not verify — exporting a tampered
    log as if it were trustworthy would be a lie by omission.
    """
    result = verify_audit_log(path)
    if not result.ok:
        raise AuditError(
            "audit log failed verification; refusing to export: "
            + "; ".join(result.errors))
    records = result.records
    if events:
        wanted = set(events)
        records = [r for r in records if r.event in wanted]
    if fmt == "jsonl":
        return "\n".join(r.to_line() for r in records) + (
            "\n" if records else "")
    if fmt == "csv":
        import csv
        import io
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(["seq", "ts", "event", "data", "prev", "hash"])
        for r in records:
            writer.writerow([r.seq, r.ts, r.event,
                             json.dumps(r.data, ensure_ascii=False,
                                        sort_keys=True),
                             r.prev, r.hash])
        return buf.getvalue()
    raise AuditError(f"unknown export format {fmt!r} (jsonl|csv)")


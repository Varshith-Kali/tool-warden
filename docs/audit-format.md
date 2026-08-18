# ToolWarden audit log format

The audit log is a **tamper-evident, hash-chained JSONL file**
(default name: `toolwarden.audit.jsonl`). Every security-relevant event —
every policy decision, every classification, every approval — is appended as
one JSON object per line.

## Record schema

```json
{
  "seq": 1,
  "ts": "2026-01-01T00:00:00Z",
  "event": "tool.checked",
  "data": {"server": "fs", "tool": "read_file", "allowed": true},
  "prev": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "hash": "sha256:<64 hex chars>"
}
```

| Field   | Meaning                                                        |
|---------|----------------------------------------------------------------|
| `seq`   | 1-based sequence number, strictly increasing, no gaps.         |
| `ts`    | ISO-8601 UTC timestamp of the event.                           |
| `event` | Dotted event name (see [Events](#events)).                     |
| `data`  | Event payload — a JSON object, schema per event type.          |
| `prev`  | `hash` of the previous record; 64 zeros for the first record.  |
| `hash`  | Digest of THIS record (see below).                             |

## Hash computation

```
hash = "sha256:" + SHA256(canonical_json({seq, ts, event, data, prev}))
```

`canonical_json` is the RFC 8785 canonical serialization used everywhere in
ToolWarden: sorted keys, no insignificant whitespace, NFC-normalized
strings. The record's own `hash` field is excluded from the digest input, so
verification is deterministic regardless of key order or formatting in the
file.

## Tamper evidence

Because each record embeds the previous record's digest, the file forms a
hash chain. Any of the following breaks every subsequent link and is caught
by `toolwarden audit verify` (or `toolwarden.audit.verify_audit_log`):

- **modification** of any field in any record → `hash mismatch`
- **deletion** of a record → `prev` link and/or `seq` gap
- **insertion** of a forged record → `prev` link and/or `seq` gap
- **truncation** → detected when appending is attempted
  (`AuditLog` refuses to continue a broken chain rather than fork it)

Verification checks, in order, for every line:

1. line parses as a JSON object with all required fields and correct types;
2. `seq` equals the expected next sequence number;
3. `prev` equals the previous record's `hash` (genesis for line 1);
4. `hash` equals the recomputed digest.

## Events

| Event            | Emitted when                                            |
|------------------|---------------------------------------------------------|
| `tool.checked`   | A pre-execution policy/fingerprint decision was made.   |
| `tool.blocked`   | A static classification BLOCK denied a tool.            |
| `tool.executed`  | An allowed tool ran and its output was (optionally) classified. |
| `output.blocked` | Post-execution output classification returned BLOCK.    |

Hosts integrating `ToolWardenGuard` may append their own dotted event names
via `AuditLog.append(event, data)`.

## Export

`toolwarden audit export` re-verifies the chain first and **refuses to
export a log that fails verification** — exporting a tampered log as if it
were trustworthy would be a lie by omission. Formats: `jsonl` (default) and
`csv`; an `--events` filter selects a subset of event names.

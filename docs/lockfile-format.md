# ToolWarden lockfile format

The lockfile (default name: `toolwarden.lock.json`) is the persistent record
of **approved tool definitions**. It is a plain, human-readable JSON file —
one entry per tool per server — storing the digest, first-approval metadata,
and the full approved definition so `verify` can render a human-readable
diff without re-contacting anything.

## Schema

```json
{
  "version": 1,
  "updated_at": "2026-01-01T00:00:00Z",
  "servers": {
    "filesystem": {
      "tools": {
        "read_file": {
          "digest": "sha256:<64 hex chars>",
          "approved_at": "2026-01-01T00:00:00Z",
          "approver": "alice@example.com",
          "description": "Read a file from disk.",
          "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}
        }
      }
    }
  }
}
```

| Field         | Meaning                                                        |
|---------------|----------------------------------------------------------------|
| `version`     | Lockfile schema version (currently `1`).                       |
| `updated_at`  | ISO-8601 UTC timestamp of the last write.                      |
| `digest`      | SHA-256 fingerprint of the canonical tool definition.          |
| `approved_at` | ISO-8601 UTC timestamp of first approval.                      |
| `approver`    | Identity string of whoever approved the tool.                  |
| `description` | The approved description text (for diffing).                   |
| `inputSchema` | The approved JSON Schema (for diffing).                        |

## Digest computation

The digest is computed over the **canonical** serialization of the tool
definition (`{name, description, inputSchema}`) using RFC 8785 canonical
JSON — sorted keys, no insignificant whitespace, NFC-normalized strings.
This makes the fingerprint deterministic regardless of key order or
formatting in the source definition. See `toolwarden.fingerprint`.

## Lifecycle

| Command                          | Effect                                            |
|----------------------------------|---------------------------------------------------|
| `toolwarden scan`                | Fingerprint every configured tool; report new/drifted/removed. Does NOT approve by default. |
| `toolwarden scan --approve-new`  | Additionally approve never-before-seen tools in place. |
| `toolwarden verify`              | Recompute fingerprints and diff against the lockfile. Exit 1 on any drift/new/removed/unreachable (fail-closed). |
| `toolwarden approve SERVER/TOOL` | Approve exactly one drifted or new tool, recording the approver. |

## Integrity guarantees

- A tool is **approved** only when its live digest equals the stored digest.
- A **drifted** tool (digest mismatch) is never treated as approved;
  `require_approval` policy resolves against the current digest.
- A **new** tool (absent from the lockfile) is never treated as approved.
- The lockfile is meant to be committed to version control so approvals are
  reviewed like code.

## Programmatic access

```python
from toolwarden.lockfile import Lockfile

lockfile = Lockfile.load("toolwarden.lock.json")
entry = lockfile.get("filesystem", "read_file")   # LockfileEntry | None
lockfile.save("toolwarden.lock.json")
```

Malformed lockfiles raise `LockfileError` (fail-closed).

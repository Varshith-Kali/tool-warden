"""Local read-only dashboard (``toolwarden ui``).

A tiny FastAPI app that surfaces the two artifacts an operator cares about:

* the LOCKFILE — which tools are approved, by whom, and when;
* the AUDIT LOG — whether the hash chain is intact, and the recent events.

Design constraints (same as the rest of ToolWarden):

* READ-ONLY. The dashboard never writes to the lockfile or the audit log.
* FAIL-CLOSED. A broken audit chain is reported as broken, never hidden.
* NO EXTERNAL ASSETS. The single HTML page is self-contained — no CDN
  scripts, no web fonts. A supply-chain-security tool should not load
  third-party bytes into its own UI.
* LOCAL ONLY. The CLI binds to 127.0.0.1 by default.

DEPENDENCY JUSTIFICATION: fastapi + uvicorn are the ``ui`` extra and are
imported lazily by ``toolwarden.cli`` so the core stays lean.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from toolwarden import __version__
from toolwarden.audit import DEFAULT_AUDIT_NAME, verify_audit_log
from toolwarden.lockfile import DEFAULT_LOCKFILE_NAME, Lockfile, LockfileError

__all__ = ["create_app"]

# Newest-first cap so a huge log cannot blow up a single response.
MAX_AUDIT_RECORDS = 500


def _lockfile_payload(lockfile_path: Path) -> dict[str, Any]:
    try:
        lockfile = Lockfile.load(lockfile_path)
    except LockfileError as exc:
        return {"path": str(lockfile_path), "error": str(exc),
                "servers": {}, "tool_count": 0}
    servers: dict[str, Any] = {}
    for server, tool, entry in lockfile.all_entries():
        servers.setdefault(server, []).append({
            "tool": tool,
            "digest": entry.digest,
            "approved_at": entry.approved_at,
            "approver": entry.approver,
            "description": entry.description,
        })
    return {
        "path": str(lockfile_path),
        "error": None,
        "servers": servers,
        "tool_count": sum(len(v) for v in servers.values()),
    }


def _audit_payload(audit_path: Path) -> dict[str, Any]:
    if not audit_path.exists():
        return {"path": str(audit_path), "exists": False, "ok": None,
                "errors": [], "record_count": 0, "records": []}
    result = verify_audit_log(audit_path)
    records = [
        {"seq": r.seq, "ts": r.ts, "event": r.event, "data": r.data}
        for r in reversed(result.records[-MAX_AUDIT_RECORDS:])
    ]
    return {
        "path": str(audit_path),
        "exists": True,
        "ok": result.ok,
        "errors": result.errors,
        "record_count": len(result.records),
        "records": records,
    }


def create_app(lockfile_path: str | Path = DEFAULT_LOCKFILE_NAME,
               audit_path: str | Path = DEFAULT_AUDIT_NAME) -> FastAPI:
    """Build the dashboard app. Paths are resolved lazily per request so the
    page always reflects the current on-disk state."""
    lockfile_path = Path(lockfile_path)
    audit_path = Path(audit_path)

    app = FastAPI(
        title="ToolWarden dashboard",
        version=__version__,
        description="Read-only view of the ToolWarden lockfile and audit log.",
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/lockfile")
    def api_lockfile() -> JSONResponse:
        payload = _lockfile_payload(lockfile_path)
        # A malformed lockfile is a hard error, not an empty dashboard.
        status = 500 if payload["error"] else 200
        return JSONResponse(payload, status_code=status)

    @app.get("/api/audit")
    def api_audit() -> JSONResponse:
        payload = _audit_payload(audit_path)
        # Broken chain => 500 so monitoring can alert on the status code.
        status = 500 if payload["ok"] is False else 200
        return JSONResponse(payload, status_code=status)

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return _INDEX_HTML

    return app


_INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ToolWarden</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a2e; }
  h1 { font-size: 1.4rem; } h2 { font-size: 1.1rem; margin-top: 2rem; }
  table { border-collapse: collapse; width: 100%; margin-top: .5rem; }
  th, td { border: 1px solid #ccc; padding: .35rem .6rem; text-align: left;
           font-size: .85rem; vertical-align: top; }
  th { background: #f0f0f5; }
  .ok { color: #0a7d32; font-weight: 600; }
  .bad { color: #b00020; font-weight: 600; }
  .muted { color: #666; }
  code { font-size: .8rem; }
</style>
</head>
<body>
<h1>ToolWarden dashboard <span class="muted" id="version"></span></h1>
<p class="muted">Read-only. Refresh to re-read the lockfile and audit log.</p>

<h2>Approved tools (lockfile)</h2>
<div id="lockfile">Loading&hellip;</div>

<h2>Audit log</h2>
<div id="audit">Loading&hellip;</div>

<script>
function esc(s) {
  return String(s).replace(/[&<>"']/g,
    c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function loadLockfile() {
  const el = document.getElementById('lockfile');
  try {
    const res = await fetch('/api/lockfile');
    const data = await res.json();
    if (data.error) { el.innerHTML = '<p class="bad">' + esc(data.error) + '</p>'; return; }
    let html = '<p>' + data.tool_count + ' approved tool(s) in <code>' +
               esc(data.path) + '</code></p>';
    for (const [server, tools] of Object.entries(data.servers)) {
      html += '<h3>' + esc(server) + '</h3><table><tr><th>tool</th>' +
              '<th>digest</th><th>approved at</th><th>approver</th></tr>';
      for (const t of tools) {
        html += '<tr><td>' + esc(t.tool) + '</td><td><code>' +
                esc(t.digest.slice(0, 19)) + '&hellip;</code></td><td>' +
                esc(t.approved_at) + '</td><td>' + esc(t.approver) + '</td></tr>';
      }
      html += '</table>';
    }
    el.innerHTML = html;
  } catch (e) { el.innerHTML = '<p class="bad">' + esc(e) + '</p>'; }
}
async function loadAudit() {
  const el = document.getElementById('audit');
  try {
    const res = await fetch('/api/audit');
    const data = await res.json();
    if (!data.exists) { el.innerHTML = '<p class="muted">No audit log at <code>' +
        esc(data.path) + '</code> yet.</p>'; return; }
    let html = data.ok
      ? '<p class="ok">chain intact &mdash; ' + data.record_count + ' record(s)</p>'
      : '<p class="bad">CHAIN BROKEN: ' + data.errors.map(esc).join('; ') + '</p>';
    html += '<table><tr><th>seq</th><th>time</th><th>event</th><th>data</th></tr>';
    for (const r of data.records) {
      html += '<tr><td>' + r.seq + '</td><td>' + esc(r.ts) + '</td><td>' +
              esc(r.event) + '</td><td><code>' +
              esc(JSON.stringify(r.data)) + '</code></td></tr>';
    }
    html += '</table>';
    el.innerHTML = html;
  } catch (e) { el.innerHTML = '<p class="bad">' + esc(e) + '</p>'; }
}
fetch('/api/health').then(r => r.json())
  .then(d => { document.getElementById('version').textContent = 'v' + d.version; });
loadLockfile(); loadAudit();
</script>
</body>
</html>
"""


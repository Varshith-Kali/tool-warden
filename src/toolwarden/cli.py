"""ToolWarden command-line interface.

Standalone integrity tooling that works with NO LLM configuration at all:

    toolwarden scan     [--config PATH] [--lockfile PATH] [--approve-new]
    toolwarden verify   [--config PATH] [--lockfile PATH]
    toolwarden approve  SERVER/TOOL [--config PATH] [--lockfile PATH]
                        [--approver IDENTITY]
    toolwarden audit verify [--log PATH]
    toolwarden audit export [--log PATH] [--format jsonl|csv]
                            [--events a,b] [--output PATH]
    toolwarden ui [--lockfile PATH] [--log PATH] [--host H] [--port P]

Exit codes:
    0  success / verify clean
    1  verify found drift, new, removed, or unreachable tools (fail-closed),
       or the audit chain failed verification
    2  usage / configuration error
"""

from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path

import click

from toolwarden import __version__
from toolwarden.audit import (
    DEFAULT_AUDIT_NAME,
    AuditError,
    export_audit_log,
    verify_audit_log,
)
from toolwarden.config import ConfigError, discover_config, load_config_file
from toolwarden.engine import (
    ServerSnapshot,
    ToolSnapshot,
    approve_tool,
    scan_into_lockfile,
    verify_against_lockfile,
)
from toolwarden.lockfile import DEFAULT_LOCKFILE_NAME, Lockfile, LockfileError
from toolwarden.mcp_client import McpClientError, StdioMcpClient

__all__ = ["main"]

#: Hosts considered loopback for the dashboard bind guardrail (§5.5).
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def _is_loopback(host: str) -> bool:
    """True when ``host`` binds only the local machine.

    Anything else (``0.0.0.0``, ``::``, a LAN/public address) exposes the
    dashboard to the network and is refused unless ``--allow-remote`` is set.
    """
    return host.strip().lower() in _LOOPBACK_HOSTS


def _default_approver() -> str:
    try:
        user = getpass.getuser()
    except Exception:
        user = "unknown"
    host = os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") \
        or "localhost"
    return f"{user}@{host}"


def _collect_snapshots(config_path, servers) -> list[ServerSnapshot]:
    """Connect to each configured server and snapshot its tools.

    Fail-closed: a server that cannot be reached or listed yields a
    ServerSnapshot with an ``error`` set, which downstream verify/scan treat
    as a hard problem rather than silently skipping.
    """
    snapshots: list[ServerSnapshot] = []
    for server in servers:
        if not server.is_stdio:
            snapshots.append(ServerSnapshot(
                name=server.name,
                error=f"transport {server.transport!r} not supported by the "
                      "integrity CLI (stdio only)",
            ))
            continue
        try:
            with StdioMcpClient(server.command, server.args,
                                env=server.env or None) as client:
                tools = client.list_tools()
            snapshots.append(ServerSnapshot(
                name=server.name,
                tools=[ToolSnapshot.from_definition(t.as_dict())
                       for t in tools],
            ))
        except McpClientError as exc:
            snapshots.append(ServerSnapshot(name=server.name, error=str(exc)))
        except Exception as exc:  # noqa: BLE001 - fail-closed catch-all
            snapshots.append(ServerSnapshot(
                name=server.name,
                error=f"unexpected error: {exc}",
            ))
    return snapshots


def _load_inputs(config, lockfile_path):
    try:
        config_path = discover_config(config)
        servers = load_config_file(config_path)
    except ConfigError as exc:
        raise click.ClickException(str(exc))
    lockfile_path = lockfile_path or DEFAULT_LOCKFILE_NAME
    try:
        lockfile = Lockfile.load(lockfile_path)
    except LockfileError as exc:
        raise click.ClickException(str(exc))
    return config_path, servers, lockfile, lockfile_path


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="toolwarden")
def main() -> None:
    """ToolWarden — integrity, policy, and audit for MCP tool surfaces."""


@main.command()
@click.option("--config", "config", default=None,
              help="Path to an MCP config file (Claude Desktop or .mcp.json).")
@click.option("--lockfile", "lockfile_path", default=None,
              help=f"Lockfile path (default: {DEFAULT_LOCKFILE_NAME}).")
@click.option("--approve-new", is_flag=True, default=False,
              help="Approve never-before-seen tools in place. Off by default.")
def scan(config, lockfile_path, approve_new):
    """Fingerprint every configured tool and update the lockfile."""
    config_path, servers, lockfile, lockfile_path = _load_inputs(
        config, lockfile_path)
    click.echo(f"Config:   {config_path}")
    click.echo(f"Lockfile: {lockfile_path}")
    snapshots = _collect_snapshots(config_path, servers)
    approver = _default_approver()
    notes = scan_into_lockfile(lockfile, snapshots, approver,
                               approve_new=approve_new)
    for note in notes:
        click.echo(note)
    lockfile.save(lockfile_path)
    click.echo(f"Wrote {lockfile_path}")


@main.command()
@click.option("--config", "config", default=None,
              help="Path to an MCP config file (Claude Desktop or .mcp.json).")
@click.option("--lockfile", "lockfile_path", default=None,
              help=f"Lockfile path (default: {DEFAULT_LOCKFILE_NAME}).")
def verify(config, lockfile_path):
    """Recompute fingerprints and diff against the lockfile.

    Exits non-zero if any previously-approved tool has drifted, if new or
    removed tools are detected, or if any server is unreachable (fail-closed).
    """
    config_path, servers, lockfile, lockfile_path = _load_inputs(
        config, lockfile_path)
    snapshots = _collect_snapshots(config_path, servers)
    result = verify_against_lockfile(lockfile, snapshots)

    for status in result.statuses:
        if status.status == "ok":
            click.echo(f"  ok        {status.server}/{status.tool}")
        elif status.status == "drifted":
            click.echo(click.style(
                f"  DRIFTED   {status.server}/{status.tool}", fg="red"))
            click.echo(status.diff)
        elif status.status == "new":
            click.echo(click.style(
                f"  NEW       {status.server}/{status.tool}", fg="yellow"))
        elif status.status == "removed":
            click.echo(click.style(
                f"  REMOVED   {status.server}/{status.tool}", fg="yellow"))
    for server, error in result.server_errors.items():
        click.echo(click.style(f"  ERROR     {server}: {error}", fg="red"))

    if result.ok:
        click.echo(click.style("verify: clean", fg="green"))
        sys.exit(0)
    click.echo(click.style(
        "verify: FAILED — drift/new/removed/unreachable detected", fg="red"))
    sys.exit(1)


@main.command()
@click.argument("target")
@click.option("--config", "config", default=None,
              help="Path to an MCP config file (Claude Desktop or .mcp.json).")
@click.option("--lockfile", "lockfile_path", default=None,
              help=f"Lockfile path (default: {DEFAULT_LOCKFILE_NAME}).")
@click.option("--approver", "approver", default=None,
              help="Identity to record as the approver (default: auto).")
def approve(target, config, lockfile_path, approver):
    """Approve exactly one drifted or new tool into the lockfile.

    TARGET must be SERVER/TOOL. There is deliberately no blanket
    "approve all" — each tool must be accepted by explicit name.
    """
    if "/" not in target:
        raise click.ClickException(
            "TARGET must be in the form SERVER/TOOL (no blanket approve-all)."
        )
    server, tool = target.split("/", 1)
    config_path, servers, lockfile, lockfile_path = _load_inputs(
        config, lockfile_path)
    snapshots = _collect_snapshots(config_path, servers)
    approver = approver or _default_approver()
    try:
        note = approve_tool(lockfile, snapshots, server, tool, approver)
    except KeyError as exc:
        raise click.ClickException(str(exc))
    click.echo(note)
    lockfile.save(lockfile_path)
    click.echo(f"Wrote {lockfile_path}")


@main.group()
def audit() -> None:
    """Inspect and export the tamper-evident audit log."""


@audit.command("verify")
@click.option("--log", "log_path", default=None,
              help=f"Audit log path (default: {DEFAULT_AUDIT_NAME}).")
def audit_verify(log_path):
    """Verify the audit log hash chain.

    Exits 0 when the chain is intact, 1 when any record fails verification
    (tampering, truncation, or corruption — all treated as failures).
    """
    log_path = log_path or DEFAULT_AUDIT_NAME
    result = verify_audit_log(log_path)
    if result.ok:
        click.echo(click.style(
            f"audit: chain intact — {len(result.records)} records verified",
            fg="green"))
        sys.exit(0)
    for error in result.errors:
        click.echo(click.style(f"  ERROR  {error}", fg="red"))
    click.echo(click.style("audit: FAILED — chain broken", fg="red"))
    sys.exit(1)


@audit.command("export")
@click.option("--log", "log_path", default=None,
              help=f"Audit log path (default: {DEFAULT_AUDIT_NAME}).")
@click.option("--format", "fmt", default="jsonl",
              type=click.Choice(["jsonl", "csv"]),
              help="Export format.")
@click.option("--events", "events", default=None,
              help="Comma-separated event names to include (default: all).")
@click.option("--output", "output", default=None,
              help="Write to this file instead of stdout.")
def audit_export(log_path, fmt, events, output):
    """Export a VERIFIED audit log as JSONL or CSV.

    Refuses to export (exit 1) if the chain does not verify — exporting a
    tampered log as if it were trustworthy would be a lie by omission.
    """
    log_path = log_path or DEFAULT_AUDIT_NAME
    wanted = [e.strip() for e in events.split(",")] if events else None
    try:
        text = export_audit_log(log_path, fmt=fmt, events=wanted)
    except AuditError as exc:
        raise click.ClickException(str(exc))
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"Wrote {output}")
    else:
        click.echo(text, nl=False)


@main.command()
@click.option("--lockfile", "lockfile_path", default=None,
              help=f"Lockfile path (default: {DEFAULT_LOCKFILE_NAME}).")
@click.option("--log", "log_path", default=None,
              help=f"Audit log path (default: {DEFAULT_AUDIT_NAME}).")
@click.option("--host", "host", default="127.0.0.1", show_default=True,
              help="Bind address. Loopback only unless --allow-remote.")
@click.option("--port", "port", default=8765, show_default=True, type=int,
              help="Port to listen on.")
@click.option("--allow-remote", is_flag=True, default=False,
              help="Permit a non-loopback bind. Strongly discouraged: the "
                   "dashboard is read-only but still exposes your approved "
                   "tool surface and audit trail to the network.")
def ui(lockfile_path, log_path, host, port, allow_remote):
    """Serve the read-only local dashboard.

    Binds to 127.0.0.1 by default. A non-loopback bind (e.g. 0.0.0.0) is
    REFUSED unless --allow-remote is passed, and even then a warning is
    printed first. Requires the ``ui`` extra: pip install "toolwarden[ui]".
    """
    if not _is_loopback(host):
        if not allow_remote:
            raise click.ClickException(
                f"refusing to bind the dashboard to non-loopback host "
                f"{host!r}: ToolWarden's dashboard is a local tool, not a "
                "service. Re-run with --allow-remote only if you "
                "understand that this exposes your lockfile and audit log "
                "on the network.")
        click.echo(click.style(
            f"WARNING: binding the dashboard to {host!r} exposes your "
            "approved tool surface and audit trail to the network. "
            "This is not a supported deployment mode.", fg="yellow"))
    try:
        import uvicorn

        from toolwarden.dashboard import create_app
    except ImportError as exc:
        raise click.ClickException(
            f"the dashboard needs the 'ui' extra ({exc}). "
            'Install it with: pip install "toolwarden[ui]"')
    app = create_app(
        lockfile_path=lockfile_path or DEFAULT_LOCKFILE_NAME,
        audit_path=log_path or DEFAULT_AUDIT_NAME)
    click.echo(f"ToolWarden dashboard: http://{host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()


"""ToolWarden command-line interface.

Standalone integrity tooling that works with NO LLM configuration at all:

    toolwarden scan     [--config PATH] [--lockfile PATH] [--approve-new]
    toolwarden verify   [--config PATH] [--lockfile PATH]
    toolwarden approve  SERVER/TOOL [--config PATH] [--lockfile PATH]
                        [--approver IDENTITY]

Exit codes:
    0  success / verify clean
    1  verify found drift, new, removed, or unreachable tools (fail-closed)
    2  usage / configuration error
"""

from __future__ import annotations

import getpass
import os
import sys

import click

from toolwarden import __version__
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


if __name__ == "__main__":
    main()


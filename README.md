# ToolWarden

**Self-hosted, embeddable security for AI agents using the Model Context
Protocol (MCP).** ToolWarden gives agent hosts three things that MCP does not
ship with: **integrity** (cryptographic fingerprinting of tool definitions),
**policy** (declarative, default-deny rules), and **audit** (a tamper-evident,
hash-chained log of every decision).

It runs **in-process, never as a proxy**. Your agent host calls a guard before
and after each tool invocation; ToolWarden records everything and tells you
whether to proceed. There is no sidecar, no network hop on the hot path, and
no new service to operate.

```
pip install toolwarden
```

Requires Python ≥ 3.11. Licensed Apache-2.0.

---

## Why

MCP lets an agent call arbitrary tools described by JSON. That surface is
attacked in two well-known ways:

- **Supply-chain / rug-pull** — a tool's definition (name, description,
  schema) changes between the time you approved it and the time it runs,
  smuggling in new capabilities or injected instructions.
- **Prompt injection** — a tool's *description* or *output* carries text that
  manipulates the agent into doing something it shouldn't.

ToolWarden addresses both with a fail-closed design: anything that cannot be
verified is denied, and anything that cannot be classified is treated as
unsafe.

## Features

- **Fingerprinting** — canonical (RFC 8785) SHA-256 digests of tool
  definitions, stable across key order and whitespace.
- **Lockfile** — a plain, human-readable JSON record of approved tools,
  including the full approved definition so drift can be diffed by a human.
- **Policy engine** — declarative YAML, first-match-wins, default-deny.
  Actions: `allow`, `deny`, `flag`, `require_approval`.
- **BYOK classification** — optional LLM-based classification of tool
  descriptions and outputs, using *your* key and *your* provider
  (Anthropic, OpenAI, Ollama, Bedrock, Azure). Degrades fail-closed.
- **Tamper-evident audit** — a hash-chained JSONL log; any modification,
  insertion, deletion, or truncation is detected.
- **Standalone CLI** — `scan`, `verify`, `approve`, `audit` work with **no LLM
  configuration at all**.

## Install

```bash
pip install toolwarden              # core: CLI + integrity + policy + audit
pip install toolwarden[anthropic]   # + Anthropic classifier adapter
pip install toolwarden[openai]      # + OpenAI adapter
pip install toolwarden[ollama]      # + Ollama adapter
pip install toolwarden[bedrock]     # + AWS Bedrock adapter
pip install toolwarden[azure]       # + Azure OpenAI adapter
pip install toolwarden[ui]          # + local dashboard (toolwarden ui)
pip install toolwarden[dev]         # + test/audit tooling
```

The core runtime depends only on `click`, `pydantic`, and `PyYAML`. Provider
SDKs are optional extras and are never imported unless you configure the
classifier for that provider.

## CLI quick start

Point ToolWarden at an MCP config (Claude Desktop format or `.mcp.json`):

```bash
# 1. Fingerprint every configured tool and write the lockfile.
#    New tools are reported but NOT approved by default.
toolwarden scan --config .mcp.json

# 2. Verify the live tool surface against the lockfile.
#    Exit 1 on any drift / new / removed / unreachable tool (fail-closed).
toolwarden verify --config .mcp.json

# 3. Approve exactly one tool, recording who approved it.
toolwarden approve filesystem/read_file --approver alice@example.com

# 4. Inspect the tamper-evident audit log.
toolwarden audit verify
toolwarden audit export --format csv --output audit.csv

# 5. Open the read-only local dashboard (requires the ui extra).
toolwarden ui
```

Commit `toolwarden.lock.json` to version control so approvals are reviewed
like code.

## Library usage

Wrap your agent's tool access with `ToolWardenGuard`:

```python
from toolwarden.lockfile import Lockfile
from toolwarden.policy import load_policy
from toolwarden.audit import AuditLog
from toolwarden.runtime import ToolWardenGuard
from toolwarden.engine import ToolSnapshot

guard = ToolWardenGuard(
    lockfile=Lockfile.load("toolwarden.lock.json"),
    policy=load_policy("toolwarden.policy.yaml"),
    audit=AuditLog("toolwarden.audit.jsonl"),
    # classifier=GuardClassifier(my_adapter),   # optional BYOK classification
)

snapshot = ToolSnapshot.from_definition(tool_definition)

# Pre-execution: fingerprint + policy (+ optional static classification).
decision = guard.check_tool("filesystem", snapshot, tool_tags=frozenset({"fs"}))
if not decision.allowed:
    raise PermissionError(decision.reason)

# Or let the guard run the tool and classify its output for you.
decision, out_check, output = guard.run_tool(
    "filesystem", snapshot, executor=lambda: call_my_tool())
if not out_check.safe:
    # Output was classified as unsafe — surface it, don't act on it.
    ...
```

The guard is a **library seam**, never a proxy: it observes and decides, and
your host performs the actual tool call.

## Policy

`toolwarden.policy.yaml`:

```yaml
version: 1
rules:
  - id: deny-destructive
    match: {tool: "delete_*"}
    action: deny
  - id: allow-fs-reads
    match: {server: filesystem, tool: "read_*"}
    action: allow
  - id: approval-gate
    match: {server: github}
    action: require_approval
  - id: watch-everything-else
    action: flag
```

See [docs/policy-format.md](docs/policy-format.md).

## Documentation

- [docs/lockfile-format.md](docs/lockfile-format.md) — lockfile schema & lifecycle
- [docs/policy-format.md](docs/policy-format.md) — policy DSL & semantics
- [docs/audit-format.md](docs/audit-format.md) — audit log schema & tamper evidence

## Design principles

1. **Fail-closed everywhere.** Unverifiable ⇒ denied. Unclassifiable ⇒ unsafe.
2. **Default-deny policy.** `default: allow` is rejected at load time.
3. **In-process, never a proxy.** No new network hop, no new service.
4. **Minimal supply chain.** A supply-chain-security tool must not itself be a
   supply-chain liability; every dependency is justified in `pyproject.toml`.
5. **Human-readable artifacts.** Lockfile and policy are plain JSON/YAML you
   can read, diff, and review.

## Development

```bash
pip install -e ".[dev]"
python -m pytest
```

## License

Apache-2.0 — see [LICENSE](LICENSE).


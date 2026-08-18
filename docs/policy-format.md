# ToolWarden policy format

A policy file (default names: `toolwarden.policy.yaml` /
`toolwarden.policy.yml`) is a declarative, ordered list of rules that decide
whether a tool call is permitted. Evaluation is **first-match-wins** and the
system is **default-deny**: if no rule matches, the tool is denied unless the
policy explicitly sets `default: flag`.

## Schema

```yaml
version: 1
default: deny            # deny (default) | flag   — "allow" is REJECTED
rules:
  - id: allow-fs-read    # optional, must be unique across the file
    match:
      server: filesystem # glob; omitted = matches any server
      tool: "read_*"     # glob; omitted = matches any tool
      tags: [fs, read]   # ANY listed tag present on the tool matches
    action: allow        # allow | deny | flag | require_approval
    reason: "..."        # optional human-readable reason (recorded in audit)
```

## Match semantics

- `server` and `tool` use shell-style globs (`*`, `?`, `[...]`) and are
  **case-sensitive**.
- All conditions present in a rule's `match` must hold (**AND**).
- `tags` matches if the tool carries **at least one** of the listed tags
  (**OR** within the tag list).
- A rule with an empty or omitted `match` matches everything.
- Unknown keys anywhere are rejected (fail-closed parsing).

## Actions

| Action             | Effect                                                              |
|--------------------|---------------------------------------------------------------------|
| `allow`            | Permit execution.                                                    |
| `deny`             | Refuse execution.                                                    |
| `flag`             | Permit, but record a loud review signal in the audit log.            |
| `require_approval` | Permit only if the tool is approved in the lockfile at its **current** digest. A drifted or new tool is never "approved". |

## Default action

- `default: deny` — the implicit and recommended default.
- `default: flag` — permitted for review-mode rollouts.
- `default: allow` — **rejected at load time**: a security policy whose
  fallback is "allow" is no policy at all.

## Example

```yaml
version: 1
rules:
  - id: deny-destructive
    match: {tool: "delete_*"}
    action: deny
    reason: "destructive tools are never permitted"

  - id: allow-fs-reads
    match: {server: filesystem, tool: "read_*"}
    action: allow

  - id: approval-gate
    match: {server: github}
    action: require_approval
    reason: "github tools need explicit approval at the current digest"

  - id: watch-everything-else
    action: flag
    reason: "catch-all review signal"
```

## Loading

```python
from toolwarden.policy import load_policy

policy = load_policy("toolwarden.policy.yaml")   # or a parsed dict
decision = policy.evaluate("filesystem", "read_file", tool_tags=frozenset({"fs"}))
# decision.action, decision.allowed, decision.rule_id, decision.reason
```

`load_policy` raises `PolicyError` (a `ValueError`) for any malformed input —
unsupported version, unknown keys, duplicate rule ids, invalid actions, or
`default: allow`.

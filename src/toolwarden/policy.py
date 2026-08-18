"""Local policy engine — declarative YAML rules, default-deny.

A policy file (``toolwarden.policy.yaml``) is an ordered list of rules.
Rules are evaluated FIRST-MATCH-WINS; if no rule matches, the default
action applies — and the default is DENY unless the policy explicitly sets
``default: flag`` (``default: allow`` is rejected: a security policy whose
fallback is "allow" is no policy at all).

Schema (documented in docs/policy-format.md)::

    version: 1
    default: deny            # deny (default) | flag   — "allow" is rejected
    rules:
      - id: allow-fs-read    # optional unique id
        match:
          server: filesystem # glob; omitted = matches any server
          tool: "read_*"     # glob; omitted = matches any tool
          tags: [fs, read]   # ANY listed tag present on the tool matches
        action: allow        # allow | deny | flag | require_approval
        reason: "..."        # optional human-readable reason

Match semantics:
  * ``server`` and ``tool`` use shell-style globs (``*``, ``?``, ``[...]``)
    and are case-sensitive.
  * All conditions present in a rule's ``match`` must hold (AND); ``tags``
    matches if the tool carries at least one of the listed tags (OR within).
  * A rule with an empty/omitted ``match`` matches everything.

Actions:
  * ``allow``             — permit execution.
  * ``deny``              — refuse execution.
  * ``flag``              — permit, but record a loud review signal (audit).
  * ``require_approval``  — permit only if the tool is approved in the
                            lockfile at its CURRENT digest.

DEPENDENCY JUSTIFICATION: PyYAML (policy file format) + stdlib.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "PolicyAction",
    "PolicyError",
    "PolicyRule",
    "Policy",
    "PolicyDecision",
    "load_policy",
    "DEFAULT_POLICY_NAMES",
]

DEFAULT_POLICY_NAMES = ("toolwarden.policy.yaml", "toolwarden.policy.yml")

_POLICY_VERSION = 1

# Actions a rule may take. "require_approval" defers to the lockfile.
ALLOWED_ACTIONS = ("allow", "deny", "flag", "require_approval")
# Permitted defaults. "allow" is deliberately not here (default-deny).
ALLOWED_DEFAULTS = ("deny", "flag")


class PolicyError(ValueError):
    """Raised for malformed policies (fail-closed)."""


class PolicyAction:
    ALLOW = "allow"
    DENY = "deny"
    FLAG = "flag"
    REQUIRE_APPROVAL = "require_approval"


@dataclass
class PolicyRule:
    """One declarative rule: match conditions + action."""

    action: str
    server_glob: str | None = None
    tool_glob: str | None = None
    tags: tuple[str, ...] = ()
    reason: str = ""
    id: str = ""

    def matches(self, server: str, tool: str,
                tool_tags: frozenset[str] = frozenset()) -> bool:
        if self.server_glob is not None and \
                not fnmatch.fnmatchcase(server, self.server_glob):
            return False
        if self.tool_glob is not None and \
                not fnmatch.fnmatchcase(tool, self.tool_glob):
            return False
        if self.tags and not (tool_tags & set(self.tags)):
            return False
        return True


@dataclass
class Policy:
    """Parsed policy: ordered rules + default action."""

    rules: list[PolicyRule] = field(default_factory=list)
    default_action: str = PolicyAction.DENY

    def evaluate(self, server: str, tool: str,
                 tool_tags: frozenset[str] = frozenset()) -> PolicyDecision:
        """First-match-wins evaluation; falls back to the default (deny)."""
        for rule in self.rules:
            if rule.matches(server, tool, tool_tags):
                return PolicyDecision(
                    action=rule.action,
                    rule_id=rule.id,
                    reason=rule.reason,
                    matched=True,
                )
        return PolicyDecision(
            action=self.default_action,
            reason="no policy rule matched (default "
                   f"{self.default_action})",
            matched=False,
        )


def _parse_match(raw: Any, where: str) -> tuple[str | None, str | None,
                                                tuple[str, ...]]:
    if raw is None:
        return None, None, ()
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: 'match' must be a mapping")
    server = raw.get("server")
    tool = raw.get("tool")
    tags_raw = raw.get("tags", [])
    if server is not None and not isinstance(server, str):
        raise PolicyError(f"{where}: match.server must be a string")
    if tool is not None and not isinstance(tool, str):
        raise PolicyError(f"{where}: match.tool must be a string")
    if not isinstance(tags_raw, list) or \
            not all(isinstance(t, str) for t in tags_raw):
        raise PolicyError(f"{where}: match.tags must be a list of strings")
    known = set(raw) - {"server", "tool", "tags"}
    if known:
        raise PolicyError(f"{where}: unknown match keys {sorted(known)}")
    return server, tool, tuple(tags_raw)


def _parse_rules(raw: Any) -> list[PolicyRule]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PolicyError("'rules' must be a list")
    rules: list[PolicyRule] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(raw):
        where = f"rules[{index}]"
        if not isinstance(item, dict):
            raise PolicyError(f"{where}: rule must be a mapping")
        action = item.get("action")
        if action not in ALLOWED_ACTIONS:
            raise PolicyError(
                f"{where}: action must be one of {ALLOWED_ACTIONS}, "
                f"got {action!r}")
        server, tool, tags = _parse_match(item.get("match"), where)
        reason = item.get("reason", "")
        rule_id = item.get("id", "")
        if not isinstance(reason, str) or not isinstance(rule_id, str):
            raise PolicyError(f"{where}: 'reason' and 'id' must be strings")
        if rule_id:
            if rule_id in seen_ids:
                raise PolicyError(f"{where}: duplicate rule id {rule_id!r}")
            seen_ids.add(rule_id)
        known = set(item) - {"action", "match", "reason", "id"}
        if known:
            raise PolicyError(f"{where}: unknown keys {sorted(known)}")
        rules.append(PolicyRule(
            action=action, server_glob=server, tool_glob=tool,
            tags=tags, reason=reason, id=rule_id,
        ))
    return rules


def load_policy(source: str | Path | dict) -> Policy:
    """Load a policy from a file path or an already-parsed mapping.

    Raises PolicyError for any structural problem — policies fail closed.
    """
    if isinstance(source, dict):
        raw: Any = source
        where = "<policy>"
    else:
        path = Path(source)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise PolicyError(f"Cannot read policy file {path}: {exc}") \
                from exc
        try:
            raw = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise PolicyError(
                f"Policy file {path} is not valid YAML: {exc}") from exc
        where = str(path)

    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: policy must be a YAML mapping")
    version = raw.get("version", _POLICY_VERSION)
    if version != _POLICY_VERSION:
        raise PolicyError(
            f"{where}: unsupported policy version {version!r} "
            f"(expected {_POLICY_VERSION})")
    default = raw.get("default", PolicyAction.DENY)
    if default not in ALLOWED_DEFAULTS:
        raise PolicyError(
            f"{where}: 'default' must be one of {ALLOWED_DEFAULTS}, got "
            f"{default!r} — ToolWarden is default-deny by design and "
            "'default: allow' is not permitted")
    known = set(raw) - {"version", "default", "rules"}
    if known:
        raise PolicyError(f"{where}: unknown top-level keys {sorted(known)}")
    return Policy(rules=_parse_rules(raw.get("rules")),
                  default_action=default)


@dataclass
class PolicyDecision:
    """Outcome of evaluating one tool against the policy."""

    action: str
    rule_id: str = ""
    reason: str = ""
    matched: bool = False  # False => the default applied

    @property
    def allowed(self) -> bool:
        """True when execution may proceed (allow, or flag-with-review).

        ``require_approval`` is NOT allowed here — the caller must resolve
        it against the lockfile first (see :meth:`Policy.evaluate`).
        """
        return self.action in (PolicyAction.ALLOW, PolicyAction.FLAG)

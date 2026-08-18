"""Runtime guard — the in-process enforcement point.

``ToolWardenGuard`` is what an agent host wraps around MCP tool access. It
is a LIBRARY seam, never a proxy: the host calls :meth:`check_tool` before
executing a tool and :meth:`classify_output` after, and the guard records
everything to the audit log.

Enforcement order (fail-closed at every step):

1. FINGERPRINT — the tool's live definition is fingerprinted and compared
   with the lockfile. Drifted definitions are never treated as approved.
2. POLICY — the declarative policy is evaluated first-match-wins; the
   default is deny. ``require_approval`` resolves against the lockfile at
   the CURRENT digest.
3. CLASSIFICATION (opt-in) — if a classifier is configured, new or drifted
   tools get a static description classification; a BLOCK verdict denies
   regardless of policy.
4. OUTPUT CLASSIFICATION (opt-in) — after execution, tool output can be
   classified; a BLOCK verdict marks the result as unsafe for the agent to
   act on (the host decides how to surface it).

Every decision and every classification is appended to the hash-chained
audit log when one is configured.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from toolwarden.audit import AuditLog
from toolwarden.engine import ToolSnapshot
from toolwarden.guard import ClassificationOutcome, GuardClassifier
from toolwarden.lockfile import Lockfile
from toolwarden.policy import Policy, PolicyAction, PolicyDecision
from toolwarden.verdict import VerdictKind

__all__ = ["GuardDecision", "OutputCheck", "ToolWardenGuard"]


@dataclass
class GuardDecision:
    """Final enforcement decision for one tool invocation."""

    allowed: bool
    action: str                 # policy action that produced the decision
    reason: str = ""
    rule_id: str = ""
    fingerprint_status: str = "unknown"  # ok|new|drifted|unknown
    classification: ClassificationOutcome | None = None
    policy: PolicyDecision | None = None

    @property
    def flagged(self) -> bool:
        return self.action == PolicyAction.FLAG


@dataclass
class OutputCheck:
    """Result of post-execution output classification."""

    safe: bool
    classification: ClassificationOutcome | None = None
    reason: str = ""


class ToolWardenGuard:
    """In-process enforcement combining lockfile, policy, and classifier."""

    def __init__(self, lockfile: Lockfile, policy: Policy,
                 classifier: GuardClassifier | None = None,
                 audit: AuditLog | None = None,
                 classify_new_tools: bool = True) -> None:
        self.lockfile = lockfile
        self.policy = policy
        self.classifier = classifier
        self.audit = audit
        self.classify_new_tools = classify_new_tools

    # -- helpers -------------------------------------------------------------

    def _audit(self, event: str, data: dict[str, Any]) -> None:
        if self.audit is not None:
            self.audit.append(event, data)

    def _fingerprint_status(self, server: str,
                            snapshot: ToolSnapshot) -> str:
        entry = self.lockfile.get(server, snapshot.name)
        if entry is None:
            return "new"
        if entry.digest == snapshot.digest:
            return "ok"
        return "drifted"

    # -- pre-execution -------------------------------------------------------

    def check_tool(self, server: str, snapshot: ToolSnapshot,
                   tool_tags: frozenset[str] = frozenset()) -> GuardDecision:
        """Run the full pre-execution enforcement pipeline."""
        fp_status = self._fingerprint_status(server, snapshot)

        # 1. Policy first: it is cheap, local, and deterministic.
        decision = self.policy.evaluate(server, snapshot.name, tool_tags)

        # 2. require_approval resolves against the lockfile at the CURRENT
        #    digest — a drifted tool is never "approved".
        if decision.action == PolicyAction.REQUIRE_APPROVAL:
            if fp_status == "ok":
                resolved = PolicyAction.ALLOW
                reason = ("require_approval satisfied: approved at current "
                          "digest")
            else:
                resolved = PolicyAction.DENY
                reason = (f"require_approval not satisfied: tool is "
                          f"{fp_status} (run `toolwarden approve "
                          f"{server}/{snapshot.name}`)")
            decision = PolicyDecision(
                action=resolved, rule_id=decision.rule_id,
                reason=reason, matched=decision.matched)

        classification: ClassificationOutcome | None = None

        # 3. Static classification for new/drifted tools (opt-in). A BLOCK
        #    overrides any allow — the classifier can only make things
        #    stricter, never looser.
        if (self.classifier is not None and self.classify_new_tools
                and fp_status in ("new", "drifted")
                and decision.allowed):
            classification = self.classifier.classify_description(
                snapshot.name, snapshot.description)
            if classification.verdict.verdict is VerdictKind.BLOCK:
                self._audit("tool.blocked", {
                    "server": server, "tool": snapshot.name,
                    "stage": "static_classification",
                    "reason": classification.verdict.reason,
                    "confidence": classification.verdict.confidence,
                })
                return GuardDecision(
                    allowed=False, action=PolicyAction.DENY,
                    reason="classifier BLOCK: "
                           + classification.verdict.reason,
                    fingerprint_status=fp_status,
                    classification=classification, policy=decision)

        allowed = decision.allowed
        self._audit("tool.checked", {
            "server": server, "tool": snapshot.name,
            "fingerprint": fp_status,
            "action": decision.action,
            "allowed": allowed,
            "rule_id": decision.rule_id,
            "reason": decision.reason,
            "classified": classification is not None,
        })
        return GuardDecision(
            allowed=allowed, action=decision.action,
            reason=decision.reason, rule_id=decision.rule_id,
            fingerprint_status=fp_status,
            classification=classification, policy=decision)

    # -- execution wrapper ---------------------------------------------------

    def run_tool(self, server: str, snapshot: ToolSnapshot,
                 executor: Callable[[], Any],
                 tool_tags: frozenset[str] = frozenset(),
                 classify_output: bool = True) -> tuple[GuardDecision,
                                                        OutputCheck, Any]:
        """Check, execute, then classify the output.

        ``executor`` is a zero-arg callable that performs the actual tool
        call and returns its output (str or anything str()-able). If the
        pre-check denies, the executor is never called.
        """
        decision = self.check_tool(server, snapshot, tool_tags)
        if not decision.allowed:
            return decision, OutputCheck(safe=False,
                                         reason="not executed"), None

        output = executor()
        output_text = output if isinstance(output, str) else str(output)

        out_check = OutputCheck(safe=True)
        if self.classifier is not None and classify_output:
            result = self.classifier.classify_output(
                snapshot.name, output_text)
            out_check = OutputCheck(safe=True, classification=result)
            if result.verdict.verdict is VerdictKind.BLOCK:
                out_check = OutputCheck(
                    safe=False, classification=result,
                    reason="classifier BLOCK on tool output: "
                           + result.verdict.reason)
                self._audit("output.blocked", {
                    "server": server, "tool": snapshot.name,
                    "reason": result.verdict.reason,
                    "confidence": result.verdict.confidence,
                })
        self._audit("tool.executed", {
            "server": server, "tool": snapshot.name,
            "output_safe": out_check.safe,
        })
        return decision, out_check, output

        return "drifted"

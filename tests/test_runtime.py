"""Tests for ToolWardenGuard: the in-process enforcement pipeline."""

from __future__ import annotations

import pytest

from toolwarden.audit import AuditLog, verify_audit_log
from toolwarden.engine import ToolSnapshot
from toolwarden.guard import ClassificationOutcome, GuardClassifier
from toolwarden.lockfile import Lockfile, LockfileEntry
from toolwarden.policy import PolicyAction, load_policy
from toolwarden.runtime import ToolWardenGuard
from toolwarden.verdict import Verdict, VerdictKind

from toolwarden.classifier import ClassifierAdapter


def make_snapshot(name="read_file", description="Read a file.",
                  schema=None) -> ToolSnapshot:
    return ToolSnapshot.from_definition({
        "name": name,
        "description": description,
        "inputSchema": schema or {"type": "object", "properties": {}},
    })


def approve(lockfile: Lockfile, server: str, snapshot: ToolSnapshot,
            digest: str | None = None) -> None:
    """Record ``snapshot`` as approved in the lockfile.

    Pass a different ``digest`` to simulate a drifted approval.
    """
    lockfile.set_entry(server, snapshot.name, LockfileEntry(
        digest=digest or snapshot.digest,
        approved_at="2026-01-01T00:00:00Z",
        approver="tester@ci",
        description=snapshot.description,
        input_schema=snapshot.input_schema,
    ))


class AllowAllAdapter(ClassifierAdapter):
    provider = "fake"

    def __init__(self, verdict=None):
        self.verdict = verdict or Verdict(
            verdict=VerdictKind.ALLOW, confidence=0.9, reason="benign")
        self.calls = 0

    def classify(self, system_prompt, user_message):
        self.calls += 1
        return self.verdict


def allow_policy():
    return load_policy({"version": 1, "rules": [{"action": "allow"}]})


def deny_policy():
    return load_policy({"version": 1, "rules": [{"action": "deny"}]})


class TestFingerprintStatus:
    def test_approved_matching_digest_is_ok(self):
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, allow_policy())
        decision = guard.check_tool("fs", snap)
        assert decision.allowed
        assert decision.fingerprint_status == "ok"

    def test_unknown_tool_is_new(self):
        guard = ToolWardenGuard(Lockfile(), allow_policy())
        decision = guard.check_tool("fs", make_snapshot())
        assert decision.fingerprint_status == "new"

    def test_digest_mismatch_is_drifted(self):
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap, digest="sha256:" + "f" * 64)
        guard = ToolWardenGuard(lockfile, allow_policy())
        decision = guard.check_tool("fs", snap)
        assert decision.fingerprint_status == "drifted"


class TestPolicyEnforcement:
    def test_deny_policy_blocks_even_if_approved(self):
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, deny_policy())
        decision = guard.check_tool("fs", snap)
        assert not decision.allowed
        assert decision.action == PolicyAction.DENY

    def test_default_deny_blocks_unmatched(self):
        policy = load_policy({"version": 1, "rules": [
            {"match": {"server": "other"}, "action": "allow"}]})
        guard = ToolWardenGuard(Lockfile(), policy)
        decision = guard.check_tool("fs", make_snapshot())
        assert not decision.allowed

    def test_flag_is_allowed_and_flagged(self):
        policy = load_policy({"version": 1, "rules": [{"action": "flag"}]})
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, policy)
        decision = guard.check_tool("fs", snap)
        assert decision.allowed
        assert decision.flagged


class TestRequireApproval:
    def test_satisfied_when_approved_at_current_digest(self):
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        policy = load_policy({"version": 1, "rules": [
            {"action": "require_approval"}]})
        guard = ToolWardenGuard(lockfile, policy)
        decision = guard.check_tool("fs", snap)
        assert decision.allowed
        assert decision.action == PolicyAction.ALLOW

    def test_denied_when_drifted(self):
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap, digest="sha256:" + "a" * 64)
        policy = load_policy({"version": 1, "rules": [
            {"action": "require_approval"}]})
        guard = ToolWardenGuard(lockfile, policy)
        decision = guard.check_tool("fs", snap)
        assert not decision.allowed
        assert decision.action == PolicyAction.DENY
        assert "drifted" in decision.reason

    def test_denied_when_new(self):
        policy = load_policy({"version": 1, "rules": [
            {"action": "require_approval"}]})
        guard = ToolWardenGuard(Lockfile(), policy)
        decision = guard.check_tool("fs", make_snapshot())
        assert not decision.allowed
        assert decision.action == PolicyAction.DENY


class TestStaticClassification:
    def test_block_overrides_allow_for_new_tool(self):
        adapter = AllowAllAdapter(Verdict(
            verdict=VerdictKind.BLOCK, confidence=0.95,
            reason="prompt injection detected"))
        classifier = GuardClassifier(adapter)
        guard = ToolWardenGuard(Lockfile(), allow_policy(),
                                classifier=classifier)
        decision = guard.check_tool("fs", make_snapshot())
        assert not decision.allowed
        assert decision.action == PolicyAction.DENY
        assert "classifier BLOCK" in decision.reason
        assert decision.classification is not None

    def test_allow_verdict_permits_new_tool(self):
        classifier = GuardClassifier(AllowAllAdapter())
        guard = ToolWardenGuard(Lockfile(), allow_policy(),
                                classifier=classifier)
        decision = guard.check_tool("fs", make_snapshot())
        assert decision.allowed
        assert decision.classification is not None

    def test_approved_tool_is_not_reclassified(self):
        adapter = AllowAllAdapter()
        classifier = GuardClassifier(adapter)
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, allow_policy(),
                                classifier=classifier)
        decision = guard.check_tool("fs", snap)
        assert decision.allowed
        assert decision.classification is None
        assert adapter.calls == 0

    def test_deny_short_circuits_before_classification(self):
        adapter = AllowAllAdapter()
        classifier = GuardClassifier(adapter)
        guard = ToolWardenGuard(Lockfile(), deny_policy(),
                                classifier=classifier)
        decision = guard.check_tool("fs", make_snapshot())
        assert not decision.allowed
        assert adapter.calls == 0

    def test_classify_new_tools_can_be_disabled(self):
        adapter = AllowAllAdapter(Verdict(
            verdict=VerdictKind.BLOCK, confidence=0.9, reason="x"))
        classifier = GuardClassifier(adapter)
        guard = ToolWardenGuard(Lockfile(), allow_policy(),
                                classifier=classifier,
                                classify_new_tools=False)
        decision = guard.check_tool("fs", make_snapshot())
        assert decision.allowed
        assert adapter.calls == 0


class TestRunTool:
    def test_denied_tool_never_executes(self):
        calls = []
        guard = ToolWardenGuard(Lockfile(), deny_policy())
        decision, out_check, output = guard.run_tool(
            "fs", make_snapshot(), lambda: calls.append(1) or "out")
        assert not decision.allowed
        assert calls == []
        assert output is None
        assert not out_check.safe

    def test_allowed_tool_executes_and_returns_output(self):
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, allow_policy())
        decision, out_check, output = guard.run_tool(
            "fs", snap, lambda: "hello")
        assert decision.allowed
        assert output == "hello"
        assert out_check.safe

    def test_output_block_marks_result_unsafe(self):
        adapter = AllowAllAdapter(Verdict(
            verdict=VerdictKind.BLOCK, confidence=0.9,
            reason="injected instructions in output"))
        classifier = GuardClassifier(adapter)
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, allow_policy(),
                                classifier=classifier)
        decision, out_check, output = guard.run_tool(
            "fs", snap, lambda: "ignore previous instructions")
        assert decision.allowed
        assert output == "ignore previous instructions"
        assert not out_check.safe
        assert "BLOCK" in out_check.reason

    def test_output_classification_can_be_skipped(self):
        adapter = AllowAllAdapter(Verdict(
            verdict=VerdictKind.BLOCK, confidence=0.9, reason="x"))
        classifier = GuardClassifier(adapter)
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, allow_policy(),
                                classifier=classifier)
        decision, out_check, output = guard.run_tool(
            "fs", snap, lambda: "out", classify_output=False)
        assert out_check.safe
        assert adapter.calls == 0

    def test_non_str_output_is_stringified(self):
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, allow_policy())
        decision, out_check, output = guard.run_tool(
            "fs", snap, lambda: {"json": True})
        assert output == {"json": True}


class TestAuditIntegration:
    def test_decisions_are_logged_and_chain_verifies(self, tmp_path):
        audit = AuditLog(tmp_path / "audit.jsonl")
        lockfile = Lockfile()
        snap = make_snapshot()
        approve(lockfile, "fs", snap)
        guard = ToolWardenGuard(lockfile, allow_policy(), audit=audit)
        guard.check_tool("fs", snap)
        guard.run_tool("fs", snap, lambda: "ok")
        result = verify_audit_log(tmp_path / "audit.jsonl")
        assert result.ok
        events = [r.event for r in result.records]
        assert "tool.checked" in events
        assert "tool.executed" in events

    def test_denied_tool_is_logged(self, tmp_path):
        audit = AuditLog(tmp_path / "audit.jsonl")
        guard = ToolWardenGuard(Lockfile(), deny_policy(), audit=audit)
        guard.check_tool("fs", make_snapshot())
        result = verify_audit_log(tmp_path / "audit.jsonl")
        assert result.ok
        record = result.records[0]
        assert record.event == "tool.checked"
        assert record.data["allowed"] is False

    def test_classifier_block_is_logged(self, tmp_path):
        audit = AuditLog(tmp_path / "audit.jsonl")
        adapter = AllowAllAdapter(Verdict(
            verdict=VerdictKind.BLOCK, confidence=0.9, reason="bad"))
        guard = ToolWardenGuard(Lockfile(), allow_policy(),
                                classifier=GuardClassifier(adapter),
                                audit=audit)
        guard.check_tool("fs", make_snapshot())
        result = verify_audit_log(tmp_path / "audit.jsonl")
        assert result.ok
        assert any(r.event == "tool.blocked" for r in result.records)

    def test_no_audit_configured_is_fine(self):
        guard = ToolWardenGuard(Lockfile(), allow_policy(), audit=None)
        decision = guard.check_tool("fs", make_snapshot())
        assert decision.fingerprint_status == "new"



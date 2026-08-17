"""Tests for GuardClassifier: failure policies, caching, degradation."""

from __future__ import annotations

import pytest

from toolwarden.classifier import ClassificationError, ClassifierAdapter
from toolwarden.guard import (
    DEGRADED_VERDICT_REASON,
    FailurePolicy,
    GuardClassifier,
)
from toolwarden.verdict import Verdict, VerdictKind


class FakeAdapter(ClassifierAdapter):
    """Adapter returning a canned verdict or raising on demand."""

    provider = "fake"

    def __init__(self, verdict=None, error=None):
        self.verdict = verdict or Verdict(
            verdict=VerdictKind.ALLOW, confidence=0.9, reason="benign")
        self.error = error
        self.calls = 0

    def classify(self, system_prompt, user_message):
        self.calls += 1
        if self.error:
            raise self.error
        return self.verdict


class TestFailurePolicy:
    def test_fail_closed_blocks_on_error(self):
        adapter = FakeAdapter(error=ClassificationError("boom"))
        guard = GuardClassifier(adapter,
                                failure_policy=FailurePolicy.FAIL_CLOSED)
        outcome = guard.classify_description("t", "text")
        assert outcome.verdict.is_block
        assert outcome.verdict.confidence == 1.0
        assert "fail-closed" in outcome.verdict.reason
        assert outcome.error == "boom"
        assert not outcome.degraded

    def test_degrade_returns_flag_and_logs(self):
        adapter = FakeAdapter(error=ClassificationError("boom"))
        guard = GuardClassifier(adapter, failure_policy=FailurePolicy.DEGRADE)
        outcome = guard.classify_description("t", "text")
        assert outcome.verdict.verdict is VerdictKind.FLAG
        assert outcome.verdict.confidence == 0.0
        assert outcome.verdict.reason == DEGRADED_VERDICT_REASON
        assert outcome.degraded is True
        assert outcome.error == "boom"

    def test_unexpected_exception_also_handled(self):
        adapter = FakeAdapter()

        def explode(*a, **k):
            raise RuntimeError("surprise")
        adapter.classify = explode
        guard = GuardClassifier(adapter,
                                failure_policy=FailurePolicy.FAIL_CLOSED)
        outcome = guard.classify_description("t", "text")
        assert outcome.verdict.is_block

    def test_default_policy_is_fail_closed(self):
        guard = GuardClassifier(FakeAdapter())
        assert guard.failure_policy is FailurePolicy.FAIL_CLOSED


class TestCaching:
    def test_second_call_hits_cache(self):
        adapter = FakeAdapter()
        guard = GuardClassifier(adapter)
        first = guard.classify_description("t", "same text")
        second = guard.classify_description("t", "same text")
        assert adapter.calls == 1
        assert first.cached is False
        assert second.cached is True
        assert second.verdict == first.verdict

    def test_different_text_not_cached(self):
        adapter = FakeAdapter()
        guard = GuardClassifier(adapter)
        guard.classify_description("t", "text A")
        guard.classify_description("t", "text B")
        assert adapter.calls == 2

    def test_different_kind_not_cached(self):
        adapter = FakeAdapter()
        guard = GuardClassifier(adapter)
        guard.classify_description("t", "same")
        guard.classify_output("t", "same")
        assert adapter.calls == 2

    def test_use_cache_false_bypasses(self):
        adapter = FakeAdapter()
        guard = GuardClassifier(adapter)
        guard.classify_description("t", "x")
        guard.classify_description("t", "x", use_cache=False)
        assert adapter.calls == 2

    def test_cache_expiry(self, monkeypatch):
        import toolwarden.guard as guard_mod
        adapter = FakeAdapter()
        guard = GuardClassifier(adapter, cache_ttl_seconds=10.0)
        now = [1000.0]
        monkeypatch.setattr(guard_mod.time, "monotonic", lambda: now[0])
        guard.classify_description("t", "x")
        now[0] += 5.0
        guard.classify_description("t", "x")
        assert adapter.calls == 1  # still fresh
        now[0] += 6.0  # total 11s > 10s TTL
        guard.classify_description("t", "x")
        assert adapter.calls == 2  # expired, reclassified

    def test_clear_cache(self):
        adapter = FakeAdapter()
        guard = GuardClassifier(adapter)
        guard.classify_description("t", "x")
        guard.clear_cache()
        guard.classify_description("t", "x")
        assert adapter.calls == 2

    def test_cache_eviction_under_pressure(self):
        adapter = FakeAdapter()
        guard = GuardClassifier(adapter, max_cache_entries=4)
        for i in range(10):
            guard.classify_description("t", f"text {i}")
        assert len(guard._cache) <= 4


class TestKindValidation:
    def test_unknown_kind_rejected(self):
        guard = GuardClassifier(FakeAdapter())
        with pytest.raises(ValueError):
            guard.classify("tool_something", "t", "x")

    def test_classify_output_helper(self):
        adapter = FakeAdapter()
        guard = GuardClassifier(adapter)
        outcome = guard.classify_output("t", "result text")
        assert outcome.verdict.is_allow

    def test_close_delegates(self):
        adapter = FakeAdapter()
        adapter.closed = False
        adapter.close = lambda: setattr(adapter, "closed", True)
        guard = GuardClassifier(adapter)
        guard.close()
        assert adapter.closed is True

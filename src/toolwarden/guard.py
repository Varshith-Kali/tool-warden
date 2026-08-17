"""GuardClassifier — the developer-facing classification entry point.

Wraps a provider adapter with:
  * prompt construction (structural delimiters + random token),
  * the configured failure policy: on any classification error, either
    FAIL CLOSED (block) or DEGRADE to policy-engine-only enforcement with a
    loud, logged degradation notice — never silently trust,
  * a TTL verdict cache keyed on (kind, tool name, content digest).

The classifier is strictly opt-in: constructing a GuardClassifier requires
an explicitly configured adapter. Nothing here runs without a provider.
"""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass
from enum import Enum

from toolwarden.classifier import (
    ClassificationError,
    ClassifierAdapter,
    build_user_payload,
)
from toolwarden.verdict import Verdict, VerdictKind

__all__ = [
    "FailurePolicy",
    "ClassificationOutcome",
    "GuardClassifier",
    "DEGRADED_VERDICT_REASON",
]

logger = logging.getLogger("toolwarden.classifier")

DEGRADED_VERDICT_REASON = (
    "classifier unavailable — degraded to policy-engine-only enforcement"
)


class FailurePolicy(str, Enum):
    """What to do when a configured classifier call fails.

    FAIL_CLOSED: treat the failure as a block (safest; default).
    DEGRADE:     return a low-confidence FLAG marked as degraded so the
                 policy engine alone decides; the degradation is logged
                 loudly and recorded in the audit trail.
    """

    FAIL_CLOSED = "fail_closed"
    DEGRADE = "degrade"


@dataclass(frozen=True)
class ClassificationOutcome:
    """Result of one classification attempt, including failure metadata."""

    verdict: Verdict
    degraded: bool = False
    error: str | None = None
    cached: bool = False


@dataclass
class _CacheEntry:
    verdict: Verdict
    expires_at: float


class GuardClassifier:
    """One-line classification wrapper around any ClassifierAdapter."""

    def __init__(self, adapter: ClassifierAdapter,
                 failure_policy: FailurePolicy = FailurePolicy.FAIL_CLOSED,
                 cache_ttl_seconds: float = 300.0,
                 max_cache_entries: int = 4096):
        self.adapter = adapter
        self.failure_policy = FailurePolicy(failure_policy)
        self.cache_ttl_seconds = cache_ttl_seconds
        self._cache: dict[str, _CacheEntry] = {}
        self._max_cache_entries = max_cache_entries

    # -- cache -------------------------------------------------------------

    @staticmethod
    def _cache_key(kind: str, name: str, text: str) -> str:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return f"{kind}|{name}|{digest}"

    def _cache_get(self, key: str) -> Verdict | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        if time.monotonic() > entry.expires_at:
            self._cache.pop(key, None)
            return None
        return entry.verdict

    def _cache_put(self, key: str, verdict: Verdict) -> None:
        if len(self._cache) >= self._max_cache_entries:
            # Evict oldest-expiring entries first (cheap approximation).
            oldest = sorted(self._cache,
                            key=lambda k: self._cache[k].expires_at)
            for stale in oldest[: max(1, len(oldest) // 4)]:
                self._cache.pop(stale, None)
        self._cache[key] = _CacheEntry(
            verdict=verdict,
            expires_at=time.monotonic() + self.cache_ttl_seconds,
        )

    # -- classification ------------------------------------------------------

    def _on_failure(self, error: str) -> ClassificationOutcome:
        if self.failure_policy is FailurePolicy.FAIL_CLOSED:
            logger.error(
                "ToolWarden classifier FAILED CLOSED: %s", error)
            return ClassificationOutcome(
                verdict=Verdict(
                    verdict=VerdictKind.BLOCK,
                    confidence=1.0,
                    reason=f"classifier failure, fail-closed: {error}",
                ),
                error=error,
            )
        # DEGRADE: policy engine alone decides; log loudly.
        logger.warning(
            "ToolWarden classifier unavailable — DEGRADING to "
            "policy-engine-only enforcement. Error: %s", error)
        return ClassificationOutcome(
            verdict=Verdict(
                verdict=VerdictKind.FLAG,
                confidence=0.0,
                reason=DEGRADED_VERDICT_REASON,
            ),
            degraded=True,
            error=error,
        )

    def classify(self, kind: str, name: str, text: str,
                 use_cache: bool = True) -> ClassificationOutcome:
        """Classify a tool description or tool output.

        ``kind`` must be "tool_description" or "tool_output".
        """
        if kind not in ("tool_description", "tool_output"):
            raise ValueError(f"Unknown classification kind: {kind!r}")
        key = self._cache_key(kind, name, text)
        if use_cache:
            cached = self._cache_get(key)
            if cached is not None:
                return ClassificationOutcome(verdict=cached, cached=True)

        system_prompt, user_message = build_user_payload(kind, name, text)
        try:
            verdict = self.adapter.classify(system_prompt, user_message)
        except ClassificationError as exc:
            return self._on_failure(str(exc))
        except Exception as exc:  # noqa: BLE001 - fail-closed catch-all
            return self._on_failure(f"unexpected adapter error: {exc}")

        if use_cache:
            self._cache_put(key, verdict)
        return ClassificationOutcome(verdict=verdict)

    def classify_description(self, name: str, description: str,
                            use_cache: bool = True) -> ClassificationOutcome:
        return self.classify("tool_description", name, description,
                             use_cache=use_cache)

    def classify_output(self, name: str, output_text: str,
                        use_cache: bool = True) -> ClassificationOutcome:
        return self.classify("tool_output", name, output_text,
                             use_cache=use_cache)

    def close(self) -> None:
        self.adapter.close()

    def clear_cache(self) -> None:
        self._cache.clear()

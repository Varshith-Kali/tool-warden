"""Anthropic adapter — verdict via forced tool use (tool_choice).

The model is REQUIRED to call the ``report_verdict`` tool; we parse the
tool_use input (structured JSON), never free text. If the response contains
no tool_use block, classification fails closed.
"""

from __future__ import annotations

from toolwarden.classifier import (
    ClassificationError,
    ClassifierAdapter,
    ClassifierConfigError,
    validate_endpoint,
)
from toolwarden.verdict import VERDICT_TOOL, Verdict

DEFAULT_MODEL = "claude-sonnet-4-5"
DEFAULT_MAX_TOKENS = 1024


class AnthropicAdapter(ClassifierAdapter):
    """Classifier adapter for the Anthropic Messages API."""

    provider = "anthropic"

    def __init__(self, api_key: str | None = None, model: str = DEFAULT_MODEL,
                 base_url: str | None = None,
                 allow_custom_endpoint: bool = False,
                 max_tokens: int = DEFAULT_MAX_TOKENS,
                 client: object | None = None):
        if client is not None:
            # Dependency injection for tests — no SDK required.
            self._client = client
        else:
            try:
                import anthropic  # lazy: optional extra
            except ImportError as exc:  # pragma: no cover
                raise ClassifierConfigError(
                    "The 'anthropic' package is required for the Anthropic "
                    "adapter. Install with: pip install toolwarden[anthropic]"
                ) from exc
            if not api_key:
                raise ClassifierConfigError(
                    "Anthropic adapter requires an API key (BYOK). Set "
                    "ANTHROPIC_API_KEY or pass api_key=..."
                )
            kwargs: dict = {"api_key": api_key}
            if base_url:
                kwargs["base_url"] = validate_endpoint(
                    base_url, allow_custom=allow_custom_endpoint)
            self._client = anthropic.Anthropic(**kwargs)
        self.model = model
        self.max_tokens = max_tokens

    def classify(self, system_prompt: str, user_message: str) -> Verdict:
        try:
            response = self._client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system_prompt,
                messages=[{"role": "user", "content": user_message}],
                tools=[VERDICT_TOOL],
                tool_choice={"type": "tool", "name": VERDICT_TOOL["name"]},
            )
        except Exception as exc:  # noqa: BLE001 - transport/SDK failure
            raise ClassificationError(
                f"Anthropic classification call failed: {exc}"
            ) from exc

        for block in getattr(response, "content", []) or []:
            if getattr(block, "type", None) == "tool_use":
                payload = getattr(block, "input", None)
                if isinstance(payload, dict):
                    return Verdict.model_validate(payload)
        raise ClassificationError(
            "Anthropic response did not contain a report_verdict tool call; "
            "refusing to parse free text (fail-closed)."
        )

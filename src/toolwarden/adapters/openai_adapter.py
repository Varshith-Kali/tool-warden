"""OpenAI adapter — verdict via structured outputs (response_format).

Uses ``response_format={"type": "json_schema", ...}`` with
``strict: true`` so the API guarantees schema-conformant JSON. The parsed
object is validated into a :class:`Verdict`; free text is never parsed.
"""

from __future__ import annotations

import json

from toolwarden.classifier import (
    ClassificationError,
    ClassifierAdapter,
    ClassifierConfigError,
    validate_endpoint,
)
from toolwarden.verdict import VERDICT_JSON_SCHEMA, Verdict

DEFAULT_MODEL = "gpt-4o-mini"


class OpenAIAdapter(ClassifierAdapter):
    """Classifier adapter for the OpenAI Chat Completions API."""

    provider = "openai"

    def __init__(self, api_key: str | None = None, model: str = DEFAULT_MODEL,
                 base_url: str | None = None,
                 allow_custom_endpoint: bool = False,
                 client: object | None = None):
        if client is not None:
            # Dependency injection for tests — no SDK required.
            self._client = client
        else:
            try:
                import openai  # lazy: optional extra
            except ImportError as exc:  # pragma: no cover
                raise ClassifierConfigError(
                    "The 'openai' package is required for the OpenAI adapter. "
                    "Install with: pip install toolwarden[openai]"
                ) from exc
            if not api_key:
                raise ClassifierConfigError(
                    "OpenAI adapter requires an API key (BYOK). Set "
                    "OPENAI_API_KEY or pass api_key=..."
                )
            kwargs: dict = {"api_key": api_key}
            if base_url:
                kwargs["base_url"] = validate_endpoint(
                    base_url, allow_custom=allow_custom_endpoint)
            self._client = openai.OpenAI(**kwargs)
        self.model = model

    def classify(self, system_prompt: str, user_message: str) -> Verdict:
        response_format = {
            "type": "json_schema",
            "json_schema": {
                "name": "report_verdict",
                "strict": True,
                "schema": VERDICT_JSON_SCHEMA,
            },
        }
        try:
            response = self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_message},
                ],
                response_format=response_format,
            )
        except Exception as exc:  # noqa: BLE001
            raise ClassificationError(
                f"OpenAI classification call failed: {exc}"
            ) from exc

        try:
            raw = response.choices[0].message.content
        except (AttributeError, IndexError, TypeError) as exc:
            raise ClassificationError(
                f"OpenAI response malformed: {exc}"
            ) from exc
        if not raw:
            raise ClassificationError(
                "OpenAI returned empty structured output (fail-closed)."
            )
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ClassificationError(
                "OpenAI structured output was not valid JSON (fail-closed)."
            ) from exc
        return Verdict.model_validate(payload)

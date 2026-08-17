"""Ollama adapter — verdict via structured JSON output (``format`` schema).

Ollama runs locally, so the endpoint allowlist permits localhost/127.0.0.1.
The ``format`` parameter constrains the model to emit JSON matching the
verdict schema; the parsed object is validated, free text is never parsed.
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

DEFAULT_MODEL = "llama3.1:8b"
DEFAULT_HOST = "http://localhost:11434"


class OllamaAdapter(ClassifierAdapter):
    """Classifier adapter for a local Ollama server."""

    provider = "ollama"

    def __init__(self, model: str = DEFAULT_MODEL, host: str = DEFAULT_HOST,
                 allow_custom_endpoint: bool = False,
                 client: object | None = None):
        if client is not None:
            # Dependency injection for tests — no SDK required.
            self._client = client
        else:
            try:
                import ollama  # lazy: optional extra
            except ImportError as exc:  # pragma: no cover
                raise ClassifierConfigError(
                    "The 'ollama' package is required for the Ollama adapter. "
                    "Install with: pip install toolwarden[ollama]"
                ) from exc
            # Ollama is local-only by design; the endpoint still goes through
            # the allowlist (localhost/127.0.0.1 are permitted hosts).
            validated = validate_endpoint(
                host, allow_custom=allow_custom_endpoint)
            self._client = ollama.Client(host=validated)
        self.model = model

    def classify(self, system_prompt: str, user_message: str) -> Verdict:
        try:
            response = self._client.chat(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_message},
                ],
                format=VERDICT_JSON_SCHEMA,
            )
        except Exception as exc:  # noqa: BLE001
            raise ClassificationError(
                f"Ollama classification call failed: {exc}"
            ) from exc

        try:
            raw = response["message"]["content"]
        except (KeyError, TypeError, IndexError) as exc:
            raise ClassificationError(
                f"Ollama response malformed: {exc}"
            ) from exc
        if not raw:
            raise ClassificationError(
                "Ollama returned empty structured output (fail-closed)."
            )
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ClassificationError(
                "Ollama structured output was not valid JSON (fail-closed)."
            ) from exc
        return Verdict.model_validate(payload)

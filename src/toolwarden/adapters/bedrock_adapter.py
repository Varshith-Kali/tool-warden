"""AWS Bedrock adapter — verdict via Converse API forced tool use.

Uses ``toolChoice`` to force the model to call ``report_verdict``; the
toolUse input (structured JSON) is validated into a Verdict.
"""

from __future__ import annotations

from toolwarden.classifier import (
    ClassificationError,
    ClassifierAdapter,
    ClassifierConfigError,
)
from toolwarden.verdict import VERDICT_JSON_SCHEMA, Verdict

DEFAULT_MODEL = "anthropic.claude-sonnet-4-5-20250929-v1:0"


class BedrockAdapter(ClassifierAdapter):
    """Classifier adapter for AWS Bedrock (Converse API)."""

    provider = "bedrock"

    def __init__(self, model: str = DEFAULT_MODEL, region: str = "us-east-1",
                 client: object | None = None, **boto_kwargs):
        if client is not None:
            self._client = client
        else:
            try:
                import boto3  # lazy: optional extra
            except ImportError as exc:  # pragma: no cover
                raise ClassifierConfigError(
                    "The 'boto3' package is required for the Bedrock adapter. "
                    "Install with: pip install toolwarden[bedrock]"
                ) from exc
            self._client = boto3.client(
                "bedrock-runtime", region_name=region, **boto_kwargs)
        self.model = model

    def classify(self, system_prompt: str, user_message: str) -> Verdict:
        tool_spec = {
            "toolSpec": {
                "name": "report_verdict",
                "description": "Report the security verdict for the "
                               "evaluated tool data.",
                "inputSchema": {"json": VERDICT_JSON_SCHEMA},
            }
        }
        try:
            response = self._client.converse(
                modelId=self.model,
                system=[{"text": system_prompt}],
                messages=[{"role": "user", "content": [
                    {"text": user_message}]}],
                toolConfig={
                    "tools": [tool_spec],
                    "toolChoice": {"tool": {"name": "report_verdict"}},
                },
            )
        except Exception as exc:  # noqa: BLE001
            raise ClassificationError(
                f"Bedrock classification call failed: {exc}"
            ) from exc

        try:
            for content in response["output"]["message"]["content"]:
                if "toolUse" in content:
                    payload = content["toolUse"].get("input")
                    if isinstance(payload, dict):
                        return Verdict.model_validate(payload)
        except (KeyError, TypeError) as exc:
            raise ClassificationError(
                f"Bedrock response malformed: {exc}"
            ) from exc
        raise ClassificationError(
            "Bedrock response did not contain a report_verdict tool use; "
            "refusing to parse free text (fail-closed)."
        )

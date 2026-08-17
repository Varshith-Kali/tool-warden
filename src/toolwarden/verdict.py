"""Classifier verdicts — the structured output every adapter must return.

Adapters MUST produce this via the provider's native structured-output or
forced-tool-use mechanism. Free-text parsing of a security classifier's own
output is itself an injection surface and is forbidden by design.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field, field_validator

__all__ = ["VerdictKind", "Verdict", "VERDICT_JSON_SCHEMA", "VERDICT_TOOL"]


class VerdictKind(str, Enum):
    """The three possible classifier outcomes."""

    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"


class Verdict(BaseModel):
    """Structured classifier decision."""

    verdict: VerdictKind
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _strip_reason(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("reason must not be blank")
        return value

    @property
    def is_block(self) -> bool:
        return self.verdict is VerdictKind.BLOCK

    @property
    def is_allow(self) -> bool:
        return self.verdict is VerdictKind.ALLOW


# JSON Schema for the verdict object — used by providers' structured-output
# mechanisms (OpenAI response_format, Ollama format) and as the input schema
# of the forced tool (Anthropic tool_choice).
VERDICT_JSON_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["allow", "flag", "block"],
            "description": "The security decision for the evaluated data.",
        },
        "confidence": {
            "type": "number",
            "minimum": 0,
            "maximum": 1,
            "description": "Model confidence in the verdict, 0..1.",
        },
        "reason": {
            "type": "string",
            "description": "Short human-readable justification. Quote the "
                           "suspicious span verbatim when blocking.",
        },
    },
    "required": ["verdict", "confidence", "reason"],
    "additionalProperties": False,
}

# Tool definition used for forced-tool-use on providers that support it.
VERDICT_TOOL: dict = {
    "name": "report_verdict",
    "description": (
        "Report the security verdict for the evaluated tool data. "
        "You MUST call this tool exactly once with your decision."
    ),
    "input_schema": VERDICT_JSON_SCHEMA,
}

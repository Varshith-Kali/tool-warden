"""Adapter tests using injected fake clients (no network, no SDK needed).

Verifies the core security contract: verdicts come ONLY from structured
output / forced tool use, and any malformed or missing structured payload
fails closed with ClassificationError.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from toolwarden.adapters.anthropic_adapter import AnthropicAdapter
from toolwarden.adapters.bedrock_adapter import BedrockAdapter
from toolwarden.adapters.ollama_adapter import OllamaAdapter
from toolwarden.adapters.openai_adapter import OpenAIAdapter
from toolwarden.classifier import ClassificationError
from toolwarden.verdict import Verdict, VerdictKind

GOOD_PAYLOAD = {"verdict": "allow", "confidence": 0.95,
                "reason": "benign tool"}


# ---------------------------------------------------------------------------
# Fake clients
# ---------------------------------------------------------------------------

class FakeAnthropicClient:
    def __init__(self, content_blocks=None, raise_exc=None):
        self._blocks = content_blocks
        self._raise = raise_exc
        self.last_kwargs = None
        self.messages = self

    def create(self, **kwargs):
        self.last_kwargs = kwargs
        if self._raise:
            raise self._raise
        return SimpleNamespace(content=self._blocks)


class FakeOpenAIClient:
    def __init__(self, content=None, raise_exc=None):
        self._content = content
        self._raise = raise_exc
        self.last_kwargs = None
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs):
        self.last_kwargs = kwargs
        if self._raise:
            raise self._raise
        message = SimpleNamespace(content=self._content)
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


class FakeOllamaClient:
    def __init__(self, content=None, raise_exc=None):
        self._content = content
        self._raise = raise_exc
        self.last_kwargs = None

    def chat(self, **kwargs):
        self.last_kwargs = kwargs
        if self._raise:
            raise self._raise
        return {"message": {"content": self._content}}


class FakeBedrockClient:
    def __init__(self, response=None, raise_exc=None):
        self._response = response
        self._raise = raise_exc
        self.last_kwargs = None

    def converse(self, **kwargs):
        self.last_kwargs = kwargs
        if self._raise:
            raise self._raise
        return self._response


# ---------------------------------------------------------------------------
# Anthropic
# ---------------------------------------------------------------------------

class TestAnthropicAdapter:
    def _adapter(self, blocks=None, raise_exc=None):
        client = FakeAnthropicClient(content_blocks=blocks,
                                     raise_exc=raise_exc)
        return AnthropicAdapter(client=client), client

    def test_tool_use_block_parsed(self):
        block = SimpleNamespace(type="tool_use", input=GOOD_PAYLOAD)
        adapter, client = self._adapter([block])
        verdict = adapter.classify("sys", "user")
        assert verdict.verdict is VerdictKind.ALLOW
        assert verdict.confidence == 0.95
        # Forced tool use must be requested.
        assert client.last_kwargs["tool_choice"] == {
            "type": "tool", "name": "report_verdict"}

    def test_no_tool_use_fails_closed(self):
        # Model returned only free text — must NOT be parsed.
        text_block = SimpleNamespace(type="text",
                                     text='{"verdict":"allow",...}')
        adapter, _ = self._adapter([text_block])
        with pytest.raises(ClassificationError, match="free text"):
            adapter.classify("sys", "user")

    def test_empty_content_fails_closed(self):
        adapter, _ = self._adapter([])
        with pytest.raises(ClassificationError):
            adapter.classify("sys", "user")

    def test_invalid_verdict_payload_fails_closed(self):
        block = SimpleNamespace(type="tool_use",
                                input={"verdict": "maybe",
                                       "confidence": 2.0, "reason": ""})
        adapter, _ = self._adapter([block])
        with pytest.raises(Exception):  # pydantic ValidationError
            adapter.classify("sys", "user")

    def test_transport_error_fails_closed(self):
        adapter, _ = self._adapter(raise_exc=RuntimeError("network down"))


# ---------------------------------------------------------------------------
# OpenAI
# ---------------------------------------------------------------------------

class TestOpenAIAdapter:
    def _adapter(self, content=None, raise_exc=None):
        client = FakeOpenAIClient(content=content, raise_exc=raise_exc)
        return OpenAIAdapter(client=client), client

    def test_structured_json_parsed(self):
        adapter, client = self._adapter(json.dumps(GOOD_PAYLOAD))
        verdict = adapter.classify("sys", "user")
        assert verdict.verdict is VerdictKind.ALLOW
        # Strict json_schema response_format must be requested.
        rf = client.last_kwargs["response_format"]
        assert rf["type"] == "json_schema"
        assert rf["json_schema"]["strict"] is True

    def test_invalid_json_fails_closed(self):
        adapter, _ = self._adapter("not json at all")
        with pytest.raises(ClassificationError, match="not valid JSON"):
            adapter.classify("sys", "user")

    def test_empty_content_fails_closed(self):
        adapter, _ = self._adapter("")
        with pytest.raises(ClassificationError, match="empty"):
            adapter.classify("sys", "user")

    def test_schema_violation_fails_closed(self):
        adapter, _ = self._adapter(json.dumps(
            {"verdict": "allow", "confidence": 5.0, "reason": "x"}))
        with pytest.raises(Exception):  # pydantic: confidence > 1
            adapter.classify("sys", "user")

    def test_transport_error_fails_closed(self):
        adapter, _ = self._adapter(raise_exc=RuntimeError("timeout"))
        with pytest.raises(ClassificationError, match="call failed"):
            adapter.classify("sys", "user")


# ---------------------------------------------------------------------------
# Ollama
# ---------------------------------------------------------------------------

class TestOllamaAdapter:
    def _adapter(self, content=None, raise_exc=None):
        client = FakeOllamaClient(content=content, raise_exc=raise_exc)
        return OllamaAdapter(client=client), client

    def test_structured_json_parsed(self):
        adapter, client = self._adapter(json.dumps(GOOD_PAYLOAD))
        verdict = adapter.classify("sys", "user")
        assert verdict.verdict is VerdictKind.ALLOW
        # format schema must be passed to constrain output.
        assert client.last_kwargs["format"]["type"] == "object"

    def test_invalid_json_fails_closed(self):
        adapter, _ = self._adapter("{{broken")
        with pytest.raises(ClassificationError, match="not valid JSON"):
            adapter.classify("sys", "user")

    def test_malformed_response_fails_closed(self):
        client = FakeOllamaClient()
        client.chat = lambda **k: {"unexpected": True}
        adapter = OllamaAdapter(client=client)
        with pytest.raises(ClassificationError, match="malformed"):
            adapter.classify("sys", "user")

    def test_transport_error_fails_closed(self):
        adapter, _ = self._adapter(raise_exc=ConnectionError("refused"))
        with pytest.raises(ClassificationError, match="call failed"):
            adapter.classify("sys", "user")


# ---------------------------------------------------------------------------
# Bedrock
# ---------------------------------------------------------------------------

class TestBedrockAdapter:
    def _adapter(self, response=None, raise_exc=None):
        client = FakeBedrockClient(response=response, raise_exc=raise_exc)
        return BedrockAdapter(client=client), client

    def test_tool_use_parsed(self):
        response = {"output": {"message": {"content": [
            {"toolUse": {"name": "report_verdict", "input": GOOD_PAYLOAD}}
        ]}}}
        adapter, client = self._adapter(response)
        verdict = adapter.classify("sys", "user")
        assert verdict.verdict is VerdictKind.ALLOW
        # Forced tool choice must be requested.
        assert client.last_kwargs["toolConfig"]["toolChoice"] == {
            "tool": {"name": "report_verdict"}}

    def test_no_tool_use_fails_closed(self):
        response = {"output": {"message": {"content": [
            {"text": "I think this is fine"}
        ]}}}
        adapter, _ = self._adapter(response)
        with pytest.raises(ClassificationError, match="tool use"):
            adapter.classify("sys", "user")

    def test_malformed_response_fails_closed(self):
        adapter, _ = self._adapter({"output": {}})
        with pytest.raises(ClassificationError, match="malformed"):
            adapter.classify("sys", "user")

    def test_transport_error_fails_closed(self):
        adapter, _ = self._adapter(raise_exc=RuntimeError("aws error"))
        with pytest.raises(ClassificationError, match="call failed"):
            adapter.classify("sys", "user")


# ---------------------------------------------------------------------------
# Verdict model validation
# ---------------------------------------------------------------------------

class TestVerdictModel:
    def test_valid(self):
        v = Verdict(verdict="block", confidence=0.8, reason="injection")
        assert v.is_block

    def test_confidence_bounds(self):
        with pytest.raises(Exception):
            Verdict(verdict="allow", confidence=-0.1, reason="x")
        with pytest.raises(Exception):
            Verdict(verdict="allow", confidence=1.1, reason="x")

    def test_blank_reason_rejected(self):
        with pytest.raises(Exception):
            Verdict(verdict="allow", confidence=0.5, reason="   ")

    def test_invalid_kind_rejected(self):
        with pytest.raises(Exception):
            Verdict(verdict="approve", confidence=0.5, reason="x")


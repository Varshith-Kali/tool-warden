"""Provider adapters for the guard-model classifier.

Every adapter implements :class:`toolwarden.classifier.ClassifierAdapter`
and MUST obtain the verdict through the provider's native structured-output
or forced-tool-use mechanism. Free-text parsing of the classifier's own
output is forbidden: it is itself an injection surface.

SDKs are imported lazily inside each adapter so the core library never
requires a provider SDK unless that provider is explicitly configured.
"""

from __future__ import annotations

from typing import Any

from toolwarden.classifier import (
    ClassificationError,
    ClassifierAdapter,
    ClassifierConfigError,
)

__all__ = ["create_adapter", "PROVIDERS"]

PROVIDERS = ("anthropic", "openai", "ollama", "bedrock", "azure")


def create_adapter(provider: str, **kwargs: Any) -> ClassifierAdapter:
    """Instantiate an adapter by provider name.

    Keyword arguments are passed through to the adapter constructor
    (``api_key``, ``base_url``, ``model``, ``allow_custom_endpoint``, ...).
    Raises ClassifierConfigError for unknown providers or missing SDKs.
    """
    provider = provider.lower()
    if provider == "anthropic":
        from toolwarden.adapters.anthropic_adapter import AnthropicAdapter
        return AnthropicAdapter(**kwargs)
    if provider == "openai":
        from toolwarden.adapters.openai_adapter import OpenAIAdapter
        return OpenAIAdapter(**kwargs)
    if provider == "ollama":
        from toolwarden.adapters.ollama_adapter import OllamaAdapter
        return OllamaAdapter(**kwargs)
    if provider == "bedrock":
        from toolwarden.adapters.bedrock_adapter import BedrockAdapter
        return BedrockAdapter(**kwargs)
    if provider == "azure":
        from toolwarden.adapters.azure_adapter import AzureOpenAIAdapter
        return AzureOpenAIAdapter(**kwargs)
    raise ClassifierConfigError(
        f"Unknown classifier provider {provider!r}; "
        f"expected one of {PROVIDERS}"
    )

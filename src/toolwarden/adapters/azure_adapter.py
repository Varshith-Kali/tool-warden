"""Azure OpenAI adapter — structured outputs against an Azure resource.

Azure OpenAI endpoints (``<resource>.openai.azure.com``) are on the
provider allowlist. Reuses the OpenAI SDK with Azure-style configuration
(api_key + base_url + api-version query param).
"""

from __future__ import annotations

from toolwarden.adapters.openai_adapter import OpenAIAdapter
from toolwarden.classifier import ClassifierConfigError, validate_endpoint

DEFAULT_MODEL = "gpt-4o-mini"


class AzureOpenAIAdapter(OpenAIAdapter):
    """Classifier adapter for Azure OpenAI deployments."""

    provider = "azure"

    def __init__(self, api_key: str | None = None, model: str = DEFAULT_MODEL,
                 base_url: str | None = None, api_version: str = "2024-10-21",
                 allow_custom_endpoint: bool = False,
                 client: object | None = None):
        if client is None:
            if not base_url:
                raise ClassifierConfigError(
                    "Azure adapter requires base_url, e.g. "
                    "https://<resource>.openai.azure.com/openai/deployments/"
                    "<deployment>"
                )
            # Validate against the allowlist before touching the network.
            validate_endpoint(base_url, allow_custom=allow_custom_endpoint)
            if api_version and "?" not in base_url:
                base_url = f"{base_url}?api-version={api_version}"
        super().__init__(
            api_key=api_key or "azure",
            model=model,
            base_url=base_url,
            allow_custom_endpoint=True,  # already validated above
            client=client,
        )

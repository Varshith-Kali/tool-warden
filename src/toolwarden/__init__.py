"""ToolWarden — self-hosted, embeddable security for MCP-based AI agents.

Core capabilities:
  * Cryptographic fingerprinting & drift detection for MCP tool definitions
  * BYOK semantic classification of tool descriptions/outputs (opt-in)
  * Declarative local policy engine (default-deny)
  * Tamper-evident hash-chained audit log

ToolWarden is a library, not a proxy: it never routes MCP or LLM traffic.
"""

from toolwarden.fingerprint import fingerprint_tool, canonical_digest

__version__ = "1.0.0"

__all__ = ["fingerprint_tool", "canonical_digest", "__version__"]

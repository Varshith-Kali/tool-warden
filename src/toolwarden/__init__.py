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


def __getattr__(name):
    """Lazy public re-exports (avoid import cycles / heavy imports)."""
    if name == "Lockfile":
        from toolwarden.lockfile import Lockfile
        return Lockfile
    if name == "Policy":
        from toolwarden.policy import Policy
        return Policy
    if name == "load_policy":
        from toolwarden.policy import load_policy
        return load_policy
    if name == "AuditLog":
        from toolwarden.audit import AuditLog
        return AuditLog
    if name == "GuardClassifier":
        from toolwarden.guard import GuardClassifier
        return GuardClassifier
    if name == "ToolWardenGuard":
        from toolwarden.runtime import ToolWardenGuard
        return ToolWardenGuard
    raise AttributeError(f"module 'toolwarden' has no attribute {name!r}")

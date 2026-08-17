"""Tool-definition fingerprinting.

A ToolWarden fingerprint is the SHA-256 digest of the RFC 8785 canonical
form of a fixed three-field envelope::

    {"description": <str>, "inputSchema": <schema with $refs inlined>,
     "name": <str>}

Only the fields that define a tool's *behavior surface* are fingerprinted:
``name``, ``description``, and ``inputSchema``. Transient fields some
servers attach (annotations, outputSchema hints, server-local metadata)
are deliberately excluded so they cannot cause false drift — but any of
them can be folded in by the caller if a deployment wants stricter
fingerprinting.

This module is pure stdlib + :mod:`toolwarden.canonical`; it never makes a
network call and never touches an LLM. Fingerprinting is the zero-config,
zero-cost integrity layer.
"""

from __future__ import annotations

from typing import Any, Mapping

from toolwarden.canonical import (
    CanonicalizationError,
    canonical_digest,
    resolve_refs,
)

__all__ = ["ToolDefinition", "fingerprint_tool", "FingerprintError"]


class FingerprintError(CanonicalizationError):
    """Raised when a tool definition cannot be fingerprinted.

    Fingerprint failures are fail-closed upstream: a tool that cannot be
    fingerprinted cannot be verified, and an unverifiable tool is treated
    as drifted (blocked) rather than silently trusted.
    """


class ToolDefinition:
    """Minimal structural view of an MCP tool.

    Accepts any mapping-like object exposing ``name``, ``description`` and
    ``inputSchema`` (the shape returned by every MCP client SDK), so
    ToolWarden does not need to depend on a specific SDK version.
    """

    __slots__ = ("name", "description", "input_schema")

    def __init__(self, name: str, description: str,
                 input_schema: Mapping[str, Any] | None):
        self.name = name
        self.description = description
        self.input_schema = dict(input_schema) if input_schema else {}

    @classmethod
    def from_any(cls, tool: Any) -> "ToolDefinition":
        """Build from an SDK Tool object, a dict, or keyword-style mapping."""
        if isinstance(tool, ToolDefinition):
            return tool
        if isinstance(tool, Mapping):
            return cls(
                name=str(tool.get("name", "")),
                description=str(tool.get("description", "") or ""),
                input_schema=tool.get("inputSchema")
                or tool.get("input_schema"),
            )
        # Duck-typed SDK object (mcp.types.Tool, etc.)
        name = getattr(tool, "name", None)
        if name is None:
            raise FingerprintError(
                f"Cannot interpret {type(tool).__name__} as an MCP tool "
                "(no 'name' attribute)"
            )
        schema = getattr(tool, "inputSchema", None)
        if schema is None:
            schema = getattr(tool, "input_schema", None)
        return cls(
            name=str(name),
            description=str(getattr(tool, "description", "") or ""),
            input_schema=schema,
        )

    def envelope(self) -> dict[str, Any]:
        """The canonical envelope that gets hashed."""
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


def fingerprint_tool(tool: Any) -> str:
    """Compute the ``sha256:<hex>`` fingerprint of an MCP tool definition.

    Steps:
      1. Normalize the tool into a :class:`ToolDefinition`.
      2. Dereference/inline any internal ``$ref`` in ``inputSchema`` so
         structurally-different-but-semantically-identical schemas match.
      3. Canonicalize (RFC 8785 + NFC) and SHA-256 the envelope.

    Raises :class:`FingerprintError` on malformed input (fail-closed).
    """
    definition = ToolDefinition.from_any(tool)
    if not definition.name:
        raise FingerprintError("Tool definition has an empty name")
    try:
        schema = resolve_refs(definition.input_schema)
    except CanonicalizationError as exc:
        raise FingerprintError(
            f"Tool {definition.name!r}: cannot fingerprint inputSchema: {exc}"
        ) from exc
    envelope = {
        "name": definition.name,
        "description": definition.description,
        "inputSchema": schema,
    }
    try:
        return canonical_digest(envelope)
    except CanonicalizationError as exc:
        raise FingerprintError(
            f"Tool {definition.name!r}: canonicalization failed: {exc}"
        ) from exc

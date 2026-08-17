"""RFC 8785 (JCS) canonicalization with NFC normalization and $ref inlining.

DEPENDENCY JUSTIFICATION: this module intentionally uses ONLY the Python
standard library (``hashlib``, ``unicodedata``, ``math``, ``decimal``,
``copy``). It is the most-trusted component in ToolWarden: every other
subsystem (lockfile, verify, audit) rests on its determinism. Keeping it
dependency-free minimizes the supply-chain attack surface of the integrity
layer itself.

What this module guarantees:
  1. Two JSON values that are *semantically identical* — differing only in
     object-key order, insignificant whitespace, number formatting
     (``1.0`` vs ``1``, ``1e+17`` vs ``100000000000000000``), or Unicode
     normalization form (NFC vs NFD spellings of the same visible text) —
     produce byte-identical canonical output and therefore the same SHA-256.
  2. Any *semantic* change — even a single homoglyph swap — changes the hash.
  3. Internal JSON-Schema ``$ref`` pointers are dereferenced and inlined
     before hashing, so two schemas that differ only in how they structure
     local ``$ref``/``definitions`` but describe the same shape hash equally.

Implementation notes (RFC 8785 conformance):
  * Object keys are sorted by their UTF-16 code-unit representation
    (NOT Python code-point order — they differ for supplementary-plane
    characters; RFC 8785 §3.2.3 mandates UTF-16 code-unit ordering).
  * Numbers are serialized per the ECMAScript ``Number::toString`` rules
    (shortest round-trip representation, ES6 exponent thresholds), which
    differs from Python ``repr`` for values like ``1e16``.
  * Strings are emitted as raw UTF-8 with only the mandatory JSON escapes;
    all strings are NFC-normalized first. This is the property that makes
    invisible-normalization injection tricks (NFD lookalikes) collapse to
    the same fingerprint as the approved text — while homoglyphs, which are
    genuinely different code points, still produce a drift signal.
"""

from __future__ import annotations

import copy
import hashlib
import math
import unicodedata
from decimal import Decimal
from typing import Any

__all__ = [
    "CanonicalizationError",
    "UnsupportedReferenceError",
    "CircularReferenceError",
    "canonicalize",
    "canonicalize_bytes",
    "canonical_digest",
    "resolve_refs",
]


class CanonicalizationError(ValueError):
    """Raised when a value cannot be deterministically canonicalized."""


class UnsupportedReferenceError(CanonicalizationError):
    """Raised for $ref targets ToolWarden refuses to silently trust.

    Fail-closed by design: external (non-fragment) $refs could resolve to
    different content at different times, which would make the fingerprint
    non-deterministic. Schemas using them must be inlined by the publisher.
    """


class CircularReferenceError(CanonicalizationError):
    """Raised when internal $refs form a cycle (cannot be inlined)."""


# ---------------------------------------------------------------------------
# String serialization
# ---------------------------------------------------------------------------

_MANDATORY_ESCAPES = {
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
    '"': '\\"',
    "\\": "\\\\",
}


def _serialize_string(value: str) -> str:
    """RFC 8785 §3.2.2.2: mandatory escapes only, raw UTF-8 otherwise."""
    parts = ['"']
    for ch in value:
        escape = _MANDATORY_ESCAPES.get(ch)
        if escape is not None:
            parts.append(escape)
        elif ord(ch) < 0x20:
            parts.append("\\u%04x" % ord(ch))
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


# ---------------------------------------------------------------------------
# Number serialization (ECMAScript Number::toString, per RFC 8785 §3.2.2.3)
# ---------------------------------------------------------------------------


def _serialize_float(value: float) -> str:
    if math.isnan(value) or math.isinf(value):
        raise CanonicalizationError(
            "NaN/Infinity are not valid JSON and cannot be canonicalized"
        )
    if value == 0.0:
        return "0"  # -0.0 canonicalizes identically to 0 per ES6
    sign = "-" if value < 0 else ""
    # Python's repr() yields the shortest round-trip decimal digit string,
    # which is the same digit sequence ES6 selects; only formatting differs.
    dec = Decimal(repr(abs(value)))
    tup = dec.as_tuple()
    digits = "".join(map(str, tup.digits))
    exponent = int(tup.exponent)  # type: ignore[arg-type]
    # Strip insignificant trailing zeros (ES6 uses the shortest form).
    stripped = len(digits) - len(digits.rstrip("0"))
    if stripped:
        digits = digits[: len(digits) - stripped]
        exponent += stripped
    k = len(digits)
    n = k + exponent  # digits-before-decimal count if written without point
    if k <= n <= 21:
        out = digits + "0" * (n - k)          # integer, possibly w/ zeros
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]   # point falls inside digits
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits      # small fraction
    else:
        mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
        exp = n - 1
        out = mantissa + "e" + ("+" if exp > 0 else "-") + str(abs(exp))
    return sign + out


# ---------------------------------------------------------------------------
# Recursive canonicalization
# ---------------------------------------------------------------------------


def _utf16_sort_key(key: str) -> bytes:
    """RFC 8785 §3.2.3: sort object keys by UTF-16 code units.

    We encode as UTF-16-BE so that lexicographic byte order equals numeric
    16-bit code-unit order. (UTF-16-LE would be wrong: little-endian byte
    order is not numeric order, e.g. U+0100 would sort before U+00FF.)
    """
    return key.encode("utf-16-be")


def canonicalize(value: Any) -> str:
    """Return the RFC 8785 canonical serialization of ``value`` as a str.

    All strings are NFC-normalized. Input must be JSON-compatible data
    (dict/list/str/int/float/bool/None).
    """
    if value is None:
        return "null"
    if isinstance(value, bool):  # must precede int check (bool is int subclass)
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _serialize_float(value)
    if isinstance(value, str):
        return _serialize_string(unicodedata.normalize("NFC", value))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        normalized: list[tuple[str, Any]] = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(
                    f"JSON object keys must be strings, got {type(key).__name__}"
                )
            normalized.append((unicodedata.normalize("NFC", key), item))
        normalized.sort(key=lambda kv: _utf16_sort_key(kv[0]))
        seen: set[str] = set()
        parts: list[str] = []
        for key, item in normalized:
            if key in seen:
                raise CanonicalizationError(
                    f"Duplicate object key after NFC normalization: {key!r}"
                )
            seen.add(key)
            parts.append(_serialize_string(key) + ":" + canonicalize(item))
        return "{" + ",".join(parts) + "}"
    raise CanonicalizationError(
        f"Cannot canonicalize value of type {type(value).__name__}"
    )


def canonicalize_bytes(value: Any) -> bytes:
    """Canonical serialization as UTF-8 bytes — the input to hashing."""
    return canonicalize(value).encode("utf-8")


def canonical_digest(value: Any) -> str:
    """``sha256:<hex>`` digest of the canonical form of ``value``."""
    return "sha256:" + hashlib.sha256(canonicalize_bytes(value)).hexdigest()


# ---------------------------------------------------------------------------
# Internal $ref inlining (JSON Schema local references)
# ---------------------------------------------------------------------------


def _resolve_json_pointer(root: Any, pointer: str) -> Any:
    """Resolve a JSON Pointer (RFC 6901) fragment against ``root``."""
    if pointer in ("", "#"):
        return root
    if not pointer.startswith("#/"):
        raise UnsupportedReferenceError(
            f"Only local fragment $refs ('#/...') are supported, got {pointer!r}. "
            "External references make fingerprints non-deterministic and are "
            "refused fail-closed."
        )
    node = root
    for raw_token in pointer[2:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict):
            if token not in node:
                raise UnsupportedReferenceError(
                    f"$ref target not found: {pointer!r} (missing key {token!r})"
                )
            node = node[token]
        elif isinstance(node, list):
            try:
                node = node[int(token)]
            except (ValueError, IndexError) as exc:
                raise UnsupportedReferenceError(
                    f"$ref target not found: {pointer!r} (bad index {token!r})"
                ) from exc
        else:
            raise UnsupportedReferenceError(
                f"$ref target not found: {pointer!r} (cannot descend into "
                f"{type(node).__name__})"
            )
    return node


def _resolve_refs_inner(schema: Any, root: Any | None = None,
                       _active: frozenset[str] | None = None) -> Any:
    """Return a deep copy of ``schema`` with all internal $refs inlined.

    Two schemas that describe the same shape but structure their local
    ``$ref``/``definitions`` differently will produce identical output and
    therefore identical fingerprints.

    Raises:
        UnsupportedReferenceError: for external or unresolvable refs
            (fail-closed — a fingerprint must never depend on content that
            can change independently of the tool definition).
        CircularReferenceError: when refs form a cycle.
    """
    if root is None:
        root = schema
    if _active is None:
        _active = frozenset()

    if isinstance(schema, dict):
        ref = schema.get("$ref")
        if isinstance(ref, str):
            if ref in _active:
                raise CircularReferenceError(
                    f"Circular $ref detected at {ref!r}; cannot inline"
                )
            target = _resolve_json_pointer(root, ref)
            # JSON Schema semantics: $ref replaces the node (siblings ignored).
            return _resolve_refs_inner(
                copy.deepcopy(target), root, _active | {ref}
            )
        return {
            key: _resolve_refs_inner(item, root, _active)
            for key, item in schema.items()
        }
    if isinstance(schema, list):
        return [_resolve_refs_inner(item, root, _active) for item in schema]
    return copy.deepcopy(schema)


def resolve_refs(schema: Any) -> Any:
    """Public entry point: inline all internal $refs, then drop the now-dead
    top-level ``definitions``/``$defs`` containers.

    Stripping the (fully inlined) definition blocks is what makes two
    schemas that differ only in $ref structuring fingerprint identically.
    Only the *top-level* containers are removed: a property legitimately
    named ``definitions`` deeper in the schema is semantically meaningful
    and is preserved.
    """
    resolved = _resolve_refs_inner(schema)
    if isinstance(resolved, dict):
        resolved.pop("definitions", None)
        resolved.pop("$defs", None)
    return resolved

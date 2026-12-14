"""Exception hierarchy shared by every HashForge core module.

Parsers in this package only ever raise :class:`ParseError` (or one of its
subclasses) for malformed input.  Low-level exceptions such as ``IndexError``,
``struct.error``, ``zlib.error`` or ``RecursionError`` are caught at the
boundary and converted, so callers can rely on a single ``except`` clause.
"""

from __future__ import annotations

__all__ = ["HashForgeError", "ParseError", "DSLError", "CorpusError", "shorten"]

#: Characters of untrusted text that an error message echoes before cutting it off.
SHORTEN_LIMIT = 60


class HashForgeError(Exception):
    """Base class for every error raised deliberately by HashForge."""


class ParseError(HashForgeError):
    """Untrusted input could not be parsed (bounds, format or hard-cap violation)."""


class DSLError(ParseError):
    """A custom hash program failed to tokenize, parse or evaluate."""


class CorpusError(ParseError):
    """An export-name corpus or hash database blob is malformed or too large."""


def shorten(value: object, limit: int = SHORTEN_LIMIT) -> str:
    """``repr(value)`` for an error message, cut off after about ``limit`` characters.

    Messages that echo untrusted input (a stored state, a hash database, a
    corpus) stay short however long that input is.
    """
    if isinstance(value, str):
        if len(value) <= limit:
            return repr(value)
        return f"{value[:limit]!r}... ({len(value)} characters)"
    text = repr(value)
    if len(text) <= limit:
        return text
    return f"{text[:limit]}... ({len(text)} characters)"

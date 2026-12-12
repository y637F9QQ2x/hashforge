"""Hardened JSON decoding for untrusted documents.

* integers longer than 20 digits are rejected (no quadratic ``int()`` work),
* ``NaN``/``Infinity`` are rejected,
* text with more objects and arrays than a valid document can hold is refused
  before it is parsed (a parsed empty list costs about 50 times its two
  characters, so a few MiB of ``[],`` would otherwise allocate GiB),
* excessive nesting (``RecursionError``), exhausted memory (``MemoryError``),
  invalid UTF-8 and syntax errors are all reported as the caller's
  :class:`ParseError` subclass.
"""

from __future__ import annotations

import json
from typing import Optional, Type, Union

from .errors import ParseError

__all__ = [
    "loads",
    "containers_outside_strings",
    "MAX_INT_DIGITS",
    "MIN_CHARS_PER_CONTAINER",
    "CHUNK_CHARS",
    "TOO_DENSE",
]

MAX_INT_DIGITS = 20
#: No valid HashForge document (exports, hash database, state) spends fewer
#: characters per object or array: the smallest shapes are '"a":[],' (7),
#: '"0":["a"],' (10) and '[0,0],' (6).
MIN_CHARS_PER_CONTAINER = 5
#: Characters examined per step of :func:`containers_outside_strings`.
CHUNK_CHARS = 256 * 1024
_SLACK_CONTAINERS = 16


def _parse_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise ValueError("integer literal too long")
    return int(text)


def _reject_constant(text: str) -> object:
    raise ValueError(f"non-finite number {text} is not allowed")


def containers_outside_strings(text: str, chunk_chars: int = CHUNK_CHARS) -> int:
    """Number of ``{`` and ``[`` characters of JSON ``text`` that are not inside a string.

    Escape sequences are neutralised first (an escaped backslash or quote can
    neither start nor end a string), then every unescaped quote toggles
    between inside and outside a string.  The text is examined in pieces of
    ``chunk_chars`` characters, so no single long C-level call holds the GIL;
    the result does not depend on the piece size.  For valid JSON the count is
    exact; for invalid JSON it is exact up to the first error, where every
    parser stops.
    """
    if isinstance(chunk_chars, bool) or not isinstance(chunk_chars, int) or chunk_chars < 1:
        raise ValueError("chunk_chars must be a positive integer")
    containers = 0
    inside = False
    escaped = False  # this piece may start with the second half of an escape that ended the previous one
    for start in range(0, len(text), chunk_chars):
        piece = text[start:start + chunk_chars]
        if escaped and piece[:1] in ("\\", '"'):
            piece = "_" + piece[1:]
        # pairs first, from the left: in \\\" the first two backslashes are one escape and the quote another
        piece = piece.replace("\\\\", "__")
        escaped = piece.endswith("\\")
        if escaped:
            piece = piece[:-1]
        piece = piece.replace('\\"', "__")
        if not (piece.count("{") or piece.count("[")):
            if piece.count('"') % 2:
                inside = not inside
            continue
        parts = piece.split('"')
        outside = "".join(parts[1::2] if inside else parts[0::2])
        containers += outside.count("{") + outside.count("[")
        if len(parts) % 2 == 0:  # an odd number of quotes
            inside = not inside
    return containers


TOO_DENSE = "JSON document holds more objects and arrays than a valid document can"


def _check_density(text: str, max_containers: Optional[int], error: Type[ParseError], message: str) -> None:
    limit = len(text) // MIN_CHARS_PER_CONTAINER + _SLACK_CONTAINERS
    if max_containers is not None:
        limit = min(limit, max_containers)
    if text.count("{") + text.count("[") <= limit:
        return
    if containers_outside_strings(text) > limit:
        raise error(message)


def loads(
    data: Union[bytes, bytearray, str],
    error: Type[ParseError] = ParseError,
    *,
    max_containers: Optional[int] = None,
    too_dense: str = TOO_DENSE,
) -> object:
    """Decode ``data`` (UTF-8 bytes or str); every failure raises ``error``.

    ``max_containers`` lowers the number of objects and arrays the document
    may hold (by default one per :data:`MIN_CHARS_PER_CONTAINER` characters);
    ``too_dense`` is the message used when a document holds more.
    """
    try:
        text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
        if not isinstance(text, str):
            raise TypeError("JSON input must be bytes or str")
        _check_density(text, max_containers, error, too_dense)
        return json.loads(text, parse_int=_parse_int, parse_constant=_reject_constant)
    except RecursionError:
        raise error("JSON nesting is too deep") from None
    except MemoryError:
        raise error("JSON document is too large to decode") from None
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise error(f"invalid JSON: {exc}") from None

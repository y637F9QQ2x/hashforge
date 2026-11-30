"""Hardened JSON decoding for untrusted documents.

* integers longer than 20 digits are rejected (no quadratic ``int()`` work),
* ``NaN``/``Infinity`` are rejected,
* excessive nesting (``RecursionError``), invalid UTF-8 and syntax errors are
  all reported as the caller's :class:`ParseError` subclass.
"""

from __future__ import annotations

import json
from typing import Type, Union

from .errors import ParseError

__all__ = ["loads", "MAX_INT_DIGITS"]

MAX_INT_DIGITS = 20


def _parse_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise ValueError("integer literal too long")
    return int(text)


def _reject_constant(text: str) -> object:
    raise ValueError(f"non-finite number {text} is not allowed")


def loads(data: Union[bytes, bytearray, str], error: Type[ParseError] = ParseError) -> object:
    """Decode ``data`` (UTF-8 bytes or str); every failure raises ``error``."""
    try:
        text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
        if not isinstance(text, str):
            raise TypeError("JSON input must be bytes or str")
        return json.loads(text, parse_int=_parse_int, parse_constant=_reject_constant)
    except RecursionError:
        raise error("JSON nesting is too deep") from None
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise error(f"invalid JSON: {exc}") from None

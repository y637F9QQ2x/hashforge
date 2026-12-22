"""Parsing of user-supplied settings values and prompt input."""

from __future__ import annotations

import re
from typing import Collection, Iterable, List, Sequence, Tuple

from .algorithms import MASK32, Algorithm, make_algorithm
from .corpus import is_valid_export_name
from .dsl import compile_program
from .errors import DSLError, ParseError, shorten

__all__ = [
    "parse_u32",
    "parse_xor_key",
    "parse_custom_algorithms",
    "parse_pairs",
    "select_algorithms",
    "CUSTOM_NAME_RE",
    "MAX_PAIRS",
    "MAX_PAIR_TEXT",
]

CUSTOM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,47}$")  # use fullmatch: "$" also matches before a final newline
_U32_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10})$")
_SEPARATORS_RE = re.compile(r"[,;\s]+")
MAX_PAIRS = 64
MAX_PAIR_TEXT = 65536


def parse_u32(text: str, what: str = "value") -> int:
    """Parse ``0x``-prefixed hex or decimal text into an unsigned 32-bit integer."""
    if not isinstance(text, str):
        raise ParseError(f"{what} must be text")
    stripped = text.strip()
    if not _U32_RE.fullmatch(stripped):
        raise ParseError(f"invalid {what} {shorten(text)}: use 0x-prefixed hex or decimal")
    value = int(stripped, 0) if stripped[:2].lower() == "0x" else int(stripped, 10)
    if value > MASK32:
        raise ParseError(f"{what} {shorten(text)} does not fit in 32 bits")
    return value


def parse_xor_key(text: str) -> int:
    """XOR key setting: empty means no key."""
    if isinstance(text, str) and not text.strip():
        return 0
    return parse_u32(text, "XOR key")


def parse_custom_algorithms(
    entries: Iterable[object], reserved: Collection[str]
) -> Tuple[List[Algorithm], List[str]]:
    """Compile ``"name: <DSL program>"`` entries.

    Returns the algorithms that compiled and one message per rejected entry.
    A name ending in ``_upper`` hashes the ASCII upper-cased export name and
    one ending in ``_wide`` hashes its UTF-16LE form, mirroring the built-in
    variants.
    """
    algorithms: List[Algorithm] = []
    errors: List[str] = []
    seen = set()
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, str) or not entry.strip():
            errors.append(f"entry {index}: expected 'name: program'")
            continue
        name, separator, source = entry.partition(":")
        name = name.strip()
        if not separator:
            errors.append(f"entry {index}: expected 'name: program'")
            continue
        if not CUSTOM_NAME_RE.fullmatch(name):
            errors.append(f"entry {index}: invalid name {shorten(name)}")
            continue
        if name in reserved or name in seen:
            errors.append(f"entry {index}: name {shorten(name)} is already used")
            continue
        try:
            program = compile_program(source)
        except DSLError as exc:
            errors.append(f"{name}: {exc}")
            continue
        transform = "upper" if name.endswith("_upper") else "wide" if name.endswith("_wide") else ""
        seen.add(name)
        algorithms.append(make_algorithm(name, program.hash, f"custom: {source.strip()}", transform))
    return algorithms, errors


def parse_pairs(text: str) -> List[Tuple[str, int]]:
    """Parse ``name=0xHASH`` samples separated by commas, semicolons or whitespace."""
    if not isinstance(text, str):
        raise ParseError("samples must be text")
    if len(text) > MAX_PAIR_TEXT:
        raise ParseError("sample text is too long")
    items = [item for item in _SEPARATORS_RE.split(text.strip()) if item]
    if not items:
        raise ParseError("no samples given; use name=0xHASH")
    if len(items) > MAX_PAIRS:
        raise ParseError(f"at most {MAX_PAIRS} samples are supported")
    pairs: List[Tuple[str, int]] = []
    for position, item in enumerate(items, start=1):
        name, separator, value = item.partition("=")
        if not separator or not name or not value:
            raise ParseError(f"sample {position}: expected name=0xHASH, got {shorten(item)}")
        if not is_valid_export_name(name):
            raise ParseError(f"sample {position}: invalid name {shorten(name)}")
        pairs.append((name, parse_u32(value, f"hash of sample {position}")))
    return pairs


def select_algorithms(requested: Sequence[object], available: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Return ``(enabled, unknown)``; a request without non-blank entries enables everything available."""
    if not requested or not any(not isinstance(item, str) or item.strip() for item in requested):
        return list(available), []
    known = set(available)
    enabled: List[str] = []
    unknown: List[str] = []
    for item in requested:
        if not isinstance(item, str):
            unknown.append(repr(item))
            continue
        name = item.strip()
        if not name:
            continue
        if name in known:
            if name not in enabled:
                enabled.append(name)
        else:
            unknown.append(name)
    return enabled, unknown

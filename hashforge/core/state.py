"""Per-binary HashForge state persisted in the analysis database.

The state remembers which constants were resolved (so the inline renderer can
be restored when a database is reopened) and which addresses received a
HashForge comment (so "Clear annotations" can remove exactly those lines).

Layout (JSON text stored as binary-view metadata)::

    {"format": "hashforge-state", "version": 1,
     "values": [["0726774c", [["ror13_additive", "kernel32.dll!LoadLibraryA"]]], ...],
     "comments": [[address, function_start_or_null], ...]}
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import jsonsafe
from .annotate import inline_label
from .errors import ParseError
from .resolver import Match

__all__ = ["ResolvedState", "STATE_FORMAT", "STATE_VERSION", "MAX_STATE_CHARS"]

STATE_FORMAT = "hashforge-state"
STATE_VERSION = 1
MAX_STATE_CHARS = 32 * 1024 * 1024
MAX_STATE_VALUES = 500_000
MAX_STATE_COMMENTS = 1_000_000
MAX_MATCHES_PER_VALUE = 16
MAX_ADDRESS = (1 << 64) - 1

_HEX_RE = re.compile(r"^[0-9a-f]{8}$")
_ALGORITHM_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")


def _address(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_ADDRESS:
        raise ParseError("addresses must be integers in [0, 2**64)")
    return value


@dataclass
class ResolvedState:
    values: Dict[int, Tuple[Match, ...]] = field(default_factory=dict)
    comments: Set[Tuple[int, Optional[int]]] = field(default_factory=set)

    def record(self, value: int, matches: Sequence[Match]) -> None:
        if matches:
            self.values[value] = tuple(matches[:MAX_MATCHES_PER_VALUE])

    def record_comment(self, address: int, function_start: Optional[int]) -> None:
        self.comments.add((address, function_start))

    def merge(self, other: "ResolvedState") -> None:
        self.values.update(other.values)
        self.comments.update(other.comments)

    def inline_labels(self) -> Dict[int, str]:
        return {value: inline_label(matches) for value, matches in self.values.items() if matches}

    def __bool__(self) -> bool:
        return bool(self.values or self.comments)

    def to_json(self) -> str:
        document = {
            "format": STATE_FORMAT,
            "version": STATE_VERSION,
            "values": [
                [f"{value:08x}", [[match.algorithm, match.label] for match in matches]]
                for value, matches in sorted(self.values.items())
            ],
            "comments": [
                [address, start]
                for address, start in sorted(self.comments, key=lambda item: (item[0], -1 if item[1] is None else item[1]))
            ],
        }
        return json.dumps(document, separators=(",", ":"), ensure_ascii=True)

    @classmethod
    def from_json(cls, text: str) -> "ResolvedState":
        """Parse persisted state; raises :class:`ParseError` on any inconsistency."""
        if not isinstance(text, str):
            raise ParseError("state must be a string")
        if len(text) > MAX_STATE_CHARS:
            raise ParseError("state is too large")
        document = jsonsafe.loads(text)
        if not isinstance(document, dict) or document.get("format") != STATE_FORMAT:
            raise ParseError("not a HashForge state document")
        if document.get("version") != STATE_VERSION or isinstance(document.get("version"), bool):
            raise ParseError("unsupported state version")
        raw_values = document.get("values", [])
        raw_comments = document.get("comments", [])
        if not isinstance(raw_values, list) or not isinstance(raw_comments, list):
            raise ParseError("'values' and 'comments' must be lists")
        if len(raw_values) > MAX_STATE_VALUES or len(raw_comments) > MAX_STATE_COMMENTS:
            raise ParseError("state has too many entries")
        state = cls()
        for item in raw_values:
            if not isinstance(item, list) or len(item) != 2:
                raise ParseError("value entries must be [hex, matches] pairs")
            key, raw_matches = item
            if not isinstance(key, str) or not _HEX_RE.match(key):
                raise ParseError(f"invalid value key {key!r}")
            if not isinstance(raw_matches, list) or not 0 < len(raw_matches) <= MAX_MATCHES_PER_VALUE:
                raise ParseError("each value needs 1-16 matches")
            matches: List[Match] = []
            for raw in raw_matches:
                if (
                    not isinstance(raw, list)
                    or len(raw) != 2
                    or not isinstance(raw[0], str)
                    or not _ALGORITHM_RE.match(raw[0])
                    or not isinstance(raw[1], str)
                    or not 0 < len(raw[1]) <= 2048
                    or not raw[1].isprintable()
                ):
                    raise ParseError("matches must be [algorithm, label] string pairs")
                matches.append(Match(raw[0], raw[1]))
            state.values[int(key, 16)] = tuple(matches)
        for item in raw_comments:
            if not isinstance(item, list) or len(item) != 2:
                raise ParseError("comment entries must be [address, function] pairs")
            address = _address(item[0])
            start = None if item[1] is None else _address(item[1])
            state.comments.add((address, start))
        return state

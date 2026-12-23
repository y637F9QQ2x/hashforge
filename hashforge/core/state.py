"""Per-binary HashForge state persisted in the analysis database.

The state remembers which constants were resolved (so the inline renderer can
be restored when a database is reopened) and which addresses received a
HashForge comment (so "Clear annotations" can remove exactly those lines).

Layout (JSON text stored as binary-view metadata)::

    {"format": "hashforge-state", "version": 1,
     "values": [["0726774c", [["ror13_additive", "kernel32.dll!LoadLibraryA"]]], ...],
     "comments": [[address, function_start_or_null], ...]}

The writer enforces the reader's limits: :meth:`ResolvedState.record` and
:meth:`ResolvedState.record_comment` refuse (return False) an entry that would
exceed :data:`MAX_STATE_VALUES`, :data:`MAX_STATE_COMMENTS` or
:data:`MAX_STATE_CHARS`, so a saved state can always be loaded again.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import jsonsafe
from .annotate import inline_label
from .errors import ParseError, shorten
from .resolver import Match, Matches

__all__ = [
    "ResolvedState",
    "STATE_FORMAT",
    "STATE_VERSION",
    "MAX_STATE_CHARS",
    "MAX_STATE_VALUES",
    "MAX_STATE_COMMENTS",
]

STATE_FORMAT = "hashforge-state"
STATE_VERSION = 1
MAX_STATE_CHARS = 32 * 1024 * 1024
MAX_STATE_VALUES = 500_000
MAX_STATE_COMMENTS = 1_000_000
MAX_MATCHES_PER_VALUE = 16
MAX_ADDRESS = (1 << 64) - 1

_HEX_RE = re.compile(r"^[0-9a-f]{8}$")  # use fullmatch: "$" also matches before a final newline
_ALGORITHM_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
# ensure_ascii writes a non-ASCII character as at most 12 characters (a \uXXXX surrogate pair)
_MAX_ESCAPE_GROWTH = 11


def _address(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_ADDRESS:
        raise ParseError("addresses must be integers in [0, 2**64)")
    return value


def _dumps(document: object) -> str:
    return json.dumps(document, separators=(",", ":"), ensure_ascii=True)


def _value_chars(value: int, matches: Sequence[Match]) -> int:
    """Characters one value entry adds to :meth:`ResolvedState.to_json` (including a separator)."""
    return len(_dumps([f"{value:08x}", [[match.algorithm, match.label] for match in matches]])) + 1


def _comment_chars(address: int, function_start: Optional[int]) -> int:
    """Characters one comment entry adds to :meth:`ResolvedState.to_json` (including a separator)."""
    return len(f"[{address},{'null' if function_start is None else function_start}]") + 1


_EMPTY_CHARS = len(_dumps({"format": STATE_FORMAT, "version": STATE_VERSION, "values": [], "comments": []}))


@dataclass
class ResolvedState:
    values: Dict[int, Tuple[Match, ...]] = field(default_factory=dict)
    comments: Set[Tuple[int, Optional[int]]] = field(default_factory=set)
    # upper bound of len(self.to_json()), kept up to date by record() and record_comment()
    _chars: int = field(default=0, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._chars = (
            _EMPTY_CHARS
            + sum(_value_chars(value, matches) for value, matches in self.values.items())
            + sum(_comment_chars(address, start) for address, start in self.comments)
        )

    def record(self, value: int, matches: Sequence[Match]) -> bool:
        """Store the matches of ``value``; False when nothing was stored (no matches, or the state is full)."""
        kept: Tuple[Match, ...] = tuple(matches[:MAX_MATCHES_PER_VALUE])
        if not kept:
            return False
        if isinstance(matches, Matches):  # keep the counts of the matches the resolver left out (not saved)
            kept = Matches(kept, matches.total, matches.labels, matches.algorithms)
        old = self.values.get(value)
        if old == kept:
            if isinstance(kept, Matches):
                self.values[value] = kept  # same saved text; refreshes the counts
            return True
        if old is None and len(self.values) >= MAX_STATE_VALUES:
            return False
        delta = _value_chars(value, kept) - (0 if old is None else _value_chars(value, old))
        if self._chars + delta > MAX_STATE_CHARS:
            return False
        self.values[value] = kept
        self._chars += delta
        return True

    def record_comment(self, address: int, function_start: Optional[int]) -> bool:
        """Remember a comment address; False when the state is full (the comment must not be written)."""
        key = (address, function_start)
        if key in self.comments:
            return True
        if len(self.comments) >= MAX_STATE_COMMENTS:
            return False
        size = _comment_chars(address, function_start)
        if self._chars + size > MAX_STATE_CHARS:
            return False
        self.comments.add(key)
        self._chars += size
        return True

    def merge(self, other: "ResolvedState") -> bool:
        """Add the entries of ``other``; False when some did not fit."""
        complete = True
        for value, matches in other.values.items():
            complete = self.record(value, matches) and complete
        for address, start in other.comments:
            complete = self.record_comment(address, start) and complete
        return complete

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
        text = _dumps(document)
        if len(text) > MAX_STATE_CHARS:  # defensive: record() and record_comment() keep the state below the cap
            raise ParseError("state is too large")
        return text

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
            if not isinstance(key, str) or not _HEX_RE.fullmatch(key):
                raise ParseError(f"invalid value key {shorten(key)}")
            if not isinstance(raw_matches, list) or not 0 < len(raw_matches) <= MAX_MATCHES_PER_VALUE:
                raise ParseError("each value needs 1-16 matches")
            matches: List[Match] = []
            for raw in raw_matches:
                if (
                    not isinstance(raw, list)
                    or len(raw) != 2
                    or not isinstance(raw[0], str)
                    or not _ALGORITHM_RE.fullmatch(raw[0])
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
        # The saved text bounds what to_json() writes for the same entries, except that it may
        # leave out the empty lists and hold non-ASCII characters that to_json() escapes.
        non_ascii = len(text) - len(text.encode("ascii", "ignore"))
        state._chars = len(text) + _EMPTY_CHARS + _MAX_ESCAPE_GROWTH * non_ascii
        return state

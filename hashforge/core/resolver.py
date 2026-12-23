"""Resolve constants found in a binary to API names.

:class:`Resolver` wraps a :class:`~.corpus.CorpusLookup` with the policy knobs
the plugin exposes (enabled algorithms, XOR key, minimum value) and caches
results.  :class:`InlineRegistry` holds the per-binary ``value -> label`` maps
consulted by the inline constant renderer; its hot path is a single
``frozenset`` membership test.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Dict, FrozenSet, Hashable, Iterable, List, Mapping, Optional, Sequence, Tuple

from .algorithms import MASK32
from .corpus import CorpusLookup, split_label

__all__ = [
    "Match",
    "Matches",
    "total_matches",
    "total_labels",
    "normalize_constant",
    "Resolver",
    "InlineRegistry",
    "DEFAULT_MIN_VALUE",
    "IGNORED_VALUES",
]

DEFAULT_MIN_VALUE = 0x10000
MASK64 = (1 << 64) - 1

#: Sentinel and fill values that are far more likely to be flags, masks or
#: debug-heap patterns than API hashes; they are never reported.
IGNORED_VALUES: FrozenSet[int] = frozenset(
    {
        0x0000FFFF, 0x7FFFFFFF, 0x80000000, 0xFFFF0000, 0xFFFFFFFE, 0xFFFFFFFF,
        0xCCCCCCCC, 0xCDCDCDCD, 0xDDDDDDDD, 0xFDFDFDFD, 0xFEEEFEEE, 0xABABABAB,
        0xBAADF00D, 0xDEADBEEF, 0xFEEDFACE, 0xCAFEBABE,
    }
)


@dataclass(frozen=True)
class Match:
    """One explanation of a constant: ``algorithm(export) == value``."""

    algorithm: str
    label: str

    @property
    def module(self) -> str:
        return split_label(self.label)[0]

    @property
    def export(self) -> str:
        return split_label(self.label)[1]


class Matches(Tuple[Match, ...]):
    """The matches of one constant (a plain tuple otherwise), possibly cut to ``max_matches``.

    ``total`` counts every match and ``labels`` every distinct label, also
    those left out of the tuple, so annotations can report them;
    ``algorithms`` lists every distinct algorithm (first-seen order), also
    those of the matches left out.
    """

    total: int
    labels: int
    algorithms: Tuple[str, ...]

    def __new__(
        cls,
        matches: Iterable[Match] = (),
        total: Optional[int] = None,
        labels: Optional[int] = None,
        algorithms: Optional[Iterable[str]] = None,
    ) -> "Matches":
        self = super().__new__(cls, matches)  # type: ignore[arg-type]
        self.total = max(len(self), len(self) if total is None else total)
        distinct = len({match.label for match in self})
        self.labels = max(distinct, distinct if labels is None else labels)
        # never fewer than the tuple holds
        self.algorithms = tuple(dict.fromkeys([match.algorithm for match in self] + list(algorithms or ())))
        return self

    @property
    def capped(self) -> bool:
        """True when matches were left out of the tuple."""
        return self.total > len(self)


def total_matches(matches: Sequence[Match]) -> int:
    """Number of matches, counting those a :class:`Matches` tuple left out."""
    return max(len(matches), getattr(matches, "total", 0))


def total_labels(matches: Sequence[Match]) -> int:
    """Number of distinct labels, counting those a :class:`Matches` tuple left out."""
    return max(len({match.label for match in matches}), getattr(matches, "labels", 0))


def normalize_constant(value: object) -> Optional[int]:
    """Map a constant as seen in code to the 32-bit value a hash would have.

    Accepts unsigned 32-bit values, negative 32-bit values (two's complement)
    and 64-bit sign extensions of 32-bit values (``0xFFFFFFFF8xxxxxxx``).
    Anything else (booleans, wider values) yields None.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if 0 <= value <= MASK32:
        return value
    if -0x80000000 <= value < 0:
        return value & MASK32
    if MASK32 < value <= MASK64 and value >> 32 == MASK32 and value & 0x80000000:
        return value & MASK32
    return None


class Resolver:
    """Look constants up in a corpus under the plugin's resolution policy."""

    def __init__(
        self,
        lookup: CorpusLookup,
        *,
        algorithms: Optional[Iterable[str]] = None,
        xor_key: int = 0,
        min_value: int = DEFAULT_MIN_VALUE,
        max_matches: int = 8,
        cache_size: int = 1 << 16,
    ) -> None:
        if not 0 <= xor_key <= MASK32:
            raise ValueError("xor_key must fit in 32 bits")
        if min_value < 0 or max_matches < 1 or cache_size < 1:
            raise ValueError("min_value must be >= 0 and max_matches/cache_size >= 1")
        self.lookup = lookup
        self.algorithms: Tuple[str, ...] = tuple(lookup.algorithms if algorithms is None else algorithms)
        self._enabled = frozenset(self.algorithms)
        self._order = {name: index for index, name in enumerate(self.algorithms)}
        self.xor_key = xor_key
        self.min_value = min_value
        self.max_matches = max_matches
        self._cache: Dict[int, Matches] = {}
        self._cache_size = cache_size

    def resolve(self, value: object) -> Tuple[Match, ...]:
        """Matches for a constant (empty tuple when it is not a known hash).

        At most ``max_matches`` are returned, as a :class:`Matches` tuple whose
        ``total`` and ``labels`` still count the ones left out.
        """
        observed = normalize_constant(value)
        if observed is None or observed < self.min_value or observed in IGNORED_VALUES:
            return ()
        cached = self._cache.get(observed)
        if cached is not None:
            return cached
        target = observed ^ self.xor_key
        if not self.lookup.might_contain(target):
            return ()
        found = [
            Match(algorithm, label)
            for algorithm, label in self.lookup.matches(target)
            if algorithm in self._enabled
        ]
        if not found:
            return ()
        found.sort(key=lambda match: self._order[match.algorithm])
        # the result keeps the full counts, so annotations do not understate the collisions
        result = Matches(
            found[: self.max_matches],
            len(found),
            len({match.label for match in found}),
            [match.algorithm for match in found],
        )
        if len(self._cache) >= self._cache_size:
            self._cache.clear()
        self._cache[observed] = result  # only hits are cached; misses are cheap
        return result

    def resolve_word(self, value: int) -> Optional[Tuple[str, str]]:
        """First ``(algorithm, label)`` for an unsigned 32-bit word, or None.

        This is the table scanner's hot path, so obvious misses are rejected
        before the general :meth:`resolve` logic runs.
        """
        if value < self.min_value or not self.lookup.might_contain(value ^ self.xor_key):
            return None
        matches = self.resolve(value)
        if not matches:
            return None
        return matches[0].algorithm, matches[0].label


class InlineRegistry:
    """Per-view ``value -> inline label`` maps for the constant renderer.

    Writers replace whole dictionaries under a lock; readers never lock and
    only ever see a complete old or new map.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._views: Dict[Hashable, Dict[int, str]] = {}
        self._known: FrozenSet[int] = frozenset()
        self.enabled = True

    def _rebuild(self) -> None:
        known = set()
        for labels in self._views.values():
            known.update(labels)
        self._known = frozenset(known)

    def set_view(self, key: Hashable, labels: Mapping[int, str]) -> None:
        with self._lock:
            if labels:
                self._views[key] = dict(labels)
            else:
                self._views.pop(key, None)
            self._rebuild()

    def update_view(self, key: Hashable, labels: Mapping[int, str]) -> None:
        with self._lock:
            merged = dict(self._views.get(key, {}))
            merged.update(labels)
            if merged:
                self._views[key] = merged
            self._rebuild()

    def clear_view(self, key: Hashable) -> None:
        self.set_view(key, {})

    def clear(self) -> None:
        with self._lock:
            self._views = {}
            self._known = frozenset()

    def has_entries(self) -> bool:
        return bool(self._known)

    def has_view(self, key: Hashable) -> bool:
        """True when labels are published for the view ``key``."""
        return key in self._views

    def known(self, value: int) -> bool:
        """Hot-path check: is ``value`` resolved in any view?"""
        return value in self._known

    def lookup(self, key: Hashable, value: int) -> Optional[str]:
        labels = self._views.get(key)
        if labels is None:
            return None
        return labels.get(value)

    def views(self) -> List[Hashable]:
        return list(self._views)

    def labels_for(self, key: Hashable) -> Dict[int, str]:
        return dict(self._views.get(key, {}))

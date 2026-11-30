"""Find tables of API hashes in raw data.

The scanner slides over the buffer one aligned word at a time, asks a resolver
whether each word is a known hash, and reports every run of at least
``min_run`` consecutive hits that contains at least ``min_run`` distinct
values (so zero-filled or repeated filler words never form a table).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .algorithms import MASK32
from .binreader import Buffer

__all__ = ["TableEntry", "TableHit", "scan_tables", "scan_tables_with", "DEFAULT_MIN_RUN", "DEFAULT_MAX_HITS"]

DEFAULT_MIN_RUN = 3
DEFAULT_MAX_HITS = 10000

# A resolver returns (algorithm, label) for a known hash, or None.
WordResolver = Callable[[int], Optional[Tuple[str, str]]]


@dataclass(frozen=True)
class TableEntry:
    offset: int
    value: int
    algorithm: str
    name: str


@dataclass(frozen=True)
class TableHit:
    offset: int
    count: int
    entries: Tuple[TableEntry, ...]
    word_size: int

    @property
    def end(self) -> int:
        return self.offset + self.count * self.word_size

    @property
    def algorithms(self) -> Tuple[str, ...]:
        seen: List[str] = []
        for entry in self.entries:
            if entry.algorithm not in seen:
                seen.append(entry.algorithm)
        return tuple(seen)


def _validate(word_size: int, min_run: int, step: int, max_hits: int) -> None:
    if word_size not in (4, 8):
        raise ValueError("word_size must be 4 or 8")
    if not isinstance(min_run, int) or min_run < 1:
        raise ValueError("min_run must be a positive integer")
    if not isinstance(step, int) or step < 1 or word_size % step:
        raise ValueError("step must be a positive divisor of word_size")
    if not isinstance(max_hits, int) or max_hits < 1:
        raise ValueError("max_hits must be a positive integer")


def scan_tables_with(
    data: Buffer,
    word_size: int,
    resolve: WordResolver,
    *,
    min_run: int = DEFAULT_MIN_RUN,
    big_endian: bool = False,
    step: Optional[int] = None,
    max_hits: int = DEFAULT_MAX_HITS,
) -> List[TableHit]:
    """Scan ``data`` for runs of words that ``resolve`` recognises.

    ``word_size`` is 4 (``uint32`` tables) or 8 (``uint64`` slots whose upper
    half must be zero).  Words are read at offsets that are multiples of
    ``step`` (default: ``word_size``); for ``step < word_size`` every phase is
    scanned separately.  At most ``max_hits`` tables are returned, sorted by
    offset.
    """
    step = word_size if step is None else step
    _validate(word_size, min_run, step, max_hits)
    view = memoryview(data)
    if view.ndim != 1 or view.format != "B":
        view = view.cast("B")
    fmt = (">" if big_endian else "<") + ("I" if word_size == 4 else "Q")
    hits: List[TableHit] = []

    def flush(run: List[TableEntry]) -> None:
        if len(run) >= min_run and len({entry.value for entry in run}) >= min_run:
            hits.append(TableHit(offset=run[0].offset, count=len(run), entries=tuple(run), word_size=word_size))

    for phase in range(0, word_size, step):
        usable = (len(view) - phase) // word_size * word_size
        if usable <= 0:
            continue
        run: List[TableEntry] = []
        offset = phase
        for (word,) in struct.iter_unpack(fmt, view[phase:phase + usable]):
            found = resolve(word) if word <= MASK32 else None
            if found is not None:
                run.append(TableEntry(offset=offset, value=word, algorithm=found[0], name=found[1]))
            elif run:
                flush(run)
                run = []
                if len(hits) >= max_hits:
                    break
            offset += word_size
        if run:
            flush(run)
        if len(hits) >= max_hits:
            break
    hits.sort(key=lambda hit: hit.offset)
    return hits[:max_hits]


def scan_tables(
    data: Buffer,
    word_size: int,
    corpus: object,
    algo_name: str,
    *,
    min_run: int = DEFAULT_MIN_RUN,
    big_endian: bool = False,
    step: Optional[int] = None,
    max_hits: int = DEFAULT_MAX_HITS,
) -> List[TableHit]:
    """Report runs of 3+ consecutive ``algo_name`` hashes known to ``corpus``.

    ``corpus`` is anything with ``lookup(algo, value) -> Optional[str]``, such
    as :class:`~.corpus.CorpusLookup`.
    """
    lookup = getattr(corpus, "lookup")

    def resolve(value: int) -> Optional[Tuple[str, str]]:
        label = lookup(algo_name, value)
        return None if label is None else (algo_name, label)

    return scan_tables_with(
        data, word_size, resolve, min_run=min_run, big_endian=big_endian, step=step, max_hits=max_hits
    )

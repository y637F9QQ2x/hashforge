"""Find tables of API hashes in raw data.

The scanner slides over the buffer one aligned word at a time, asks a resolver
whether each word is a known hash, and reports every run of at least
``min_run`` consecutive hits that contains at least ``min_run`` distinct
values (so zero-filled or repeated filler words never form a table).

Work is bounded: a run longer than :data:`MAX_TABLE_ENTRIES` is reported as
several consecutive tables (each continuation directly follows the previous
one), and a scan stops once ``max_hits`` tables or ``max_entries`` table
entries have been reported, or once fewer than ``min_run`` entries of that
budget are left, so that no further table could be reported.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .algorithms import MASK32
from .binreader import Buffer

__all__ = [
    "TableEntry",
    "TableHit",
    "TableHits",
    "scan_tables",
    "scan_tables_with",
    "DEFAULT_MIN_RUN",
    "DEFAULT_MAX_HITS",
    "DEFAULT_MAX_ENTRIES",
    "MAX_TABLE_ENTRIES",
    "POLL_WORDS",
]

DEFAULT_MIN_RUN = 3
DEFAULT_MAX_HITS = 10000
#: Longest table reported as one hit; a longer run continues in the next hit.
MAX_TABLE_ENTRIES = 4096
#: Default limit on the table entries one scan reports (all hits together).
DEFAULT_MAX_ENTRIES = 100_000
#: Words examined between two calls of the ``progress`` and ``should_stop`` callbacks.
POLL_WORDS = 65536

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


class TableHits(List[TableHit]):
    """The tables one scan reported, sorted by offset (a plain list otherwise).

    ``stop_reason`` is None when the whole buffer was scanned.  Otherwise it
    names why the scan ended early, so later tables may be missing:
    ``"max_hits"`` or ``"max_entries"`` (a cap was reached; also set when the
    cap is reached exactly at the end of the data) or ``"should_stop"``.
    """

    stop_reason: Optional[str] = None

    @property
    def truncated(self) -> bool:
        return self.stop_reason is not None


def _validate(word_size: int, min_run: int, step: int, max_hits: int, max_entries: int) -> None:
    if word_size not in (4, 8):
        raise ValueError("word_size must be 4 or 8")
    if not isinstance(min_run, int) or min_run < 1:
        raise ValueError("min_run must be a positive integer")
    if not isinstance(step, int) or step < 1 or word_size % step:
        raise ValueError("step must be a positive divisor of word_size")
    if not isinstance(max_hits, int) or max_hits < 1:
        raise ValueError("max_hits must be a positive integer")
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
        raise ValueError("max_entries must be a positive integer")


def scan_tables_with(
    data: Buffer,
    word_size: int,
    resolve: WordResolver,
    *,
    min_run: int = DEFAULT_MIN_RUN,
    big_endian: bool = False,
    step: Optional[int] = None,
    max_hits: int = DEFAULT_MAX_HITS,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    should_stop: Optional[Callable[[], bool]] = None,
    progress: Optional[Callable[[int], None]] = None,
) -> TableHits:
    """Scan ``data`` for runs of words that ``resolve`` recognises.

    ``word_size`` is 4 (``uint32`` tables) or 8 (``uint64`` slots whose upper
    half must be zero).  Words are read at offsets that are multiples of
    ``step`` (default: ``word_size``); for ``step < word_size`` every phase is
    scanned separately.  At most ``max_hits`` tables and ``max_entries`` table
    entries in total are returned, sorted by offset.  A run longer than
    :data:`MAX_TABLE_ENTRIES` is returned as consecutive tables; a continuation
    is reported even when it is shorter than ``min_run``.

    Every :data:`POLL_WORDS` words, ``progress(done)`` receives the number of
    bytes examined so far (at most ``len(data)``) and ``should_stop()`` is
    asked whether to stop; when it returns True the tables found so far are
    returned.  The result's ``stop_reason`` tells whether the scan ended early.
    """
    step = word_size if step is None else step
    _validate(word_size, min_run, step, max_hits, max_entries)
    view = memoryview(data)
    if view.ndim != 1 or view.format != "B":
        view = view.cast("B")
    fmt = (">" if big_endian else "<") + ("I" if word_size == 4 else "Q")
    table_cap = MAX_TABLE_ENTRIES
    poll_every = max(1, POLL_WORDS)
    hits: List[TableHit] = []
    entries_total = 0

    def flush(run: List[TableEntry], continued: bool) -> bool:
        """Report ``run`` if it is a table; ``continued`` runs extend a table that already qualified."""
        nonlocal entries_total
        if not continued and (len(run) < min_run or len({entry.value for entry in run}) < min_run):
            return False
        hits.append(TableHit(offset=run[0].offset, count=len(run), entries=tuple(run), word_size=word_size))
        entries_total += len(run)
        return True

    def exhausted(continuing: bool = False) -> bool:
        if len(hits) >= max_hits or entries_total >= max_entries:
            return True
        # a new table needs at least ``min_run`` entries: once fewer are left in
        # the budget, only the continuation of a table that was cut can be reported
        return not continuing and max_entries - entries_total < min_run

    stopped = False
    cut = False  # the scan ended at max_hits or max_entries
    countdown = poll_every
    words_done = 0
    for phase in range(0, word_size, step):
        if exhausted():
            cut = True
            break
        usable = (len(view) - phase) // word_size * word_size
        if usable <= 0:
            continue
        run: List[TableEntry] = []
        continued = False
        offset = phase
        for (word,) in struct.iter_unpack(fmt, view[phase:phase + usable]):
            found = resolve(word) if word <= MASK32 else None
            if found is not None:
                run.append(TableEntry(offset=offset, value=word, algorithm=found[0], name=found[1]))
                if len(run) >= table_cap or entries_total + len(run) >= max_entries:
                    continued = flush(run, continued)
                    run = []
                    if exhausted(continued):
                        cut = True
                        break
            else:
                was_run = bool(run)
                if was_run:
                    flush(run, continued)
                    run = []
                continued = False  # a miss always ends the table, even right after a cut at the cap
                if was_run and exhausted():
                    cut = True
                    break
            offset += word_size
            countdown -= 1
            if not countdown:
                countdown = poll_every
                words_done += poll_every
                if progress is not None:
                    progress(min(words_done * step, len(view)))
                if should_stop is not None and should_stop():
                    stopped = True
                    break
        if run:
            flush(run, continued)
        if stopped or exhausted():
            cut = cut or (not stopped and phase + step < word_size)
            break
    hits.sort(key=lambda hit: hit.offset)
    result = TableHits(hits[:max_hits])
    if stopped:
        result.stop_reason = "should_stop"
    elif cut or len(hits) > max_hits:
        result.stop_reason = "max_hits" if len(hits) >= max_hits else "max_entries"
    return result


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
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> TableHits:
    """Report runs of 3+ consecutive ``algo_name`` hashes known to ``corpus``.

    ``corpus`` is anything with ``lookup(algo, value) -> Optional[str]``, such
    as :class:`~.corpus.CorpusLookup`.
    """
    lookup = getattr(corpus, "lookup")

    def resolve(value: int) -> Optional[Tuple[str, str]]:
        label = lookup(algo_name, value)
        return None if label is None else (algo_name, label)

    return scan_tables_with(
        data, word_size, resolve, min_run=min_run, big_endian=big_endian, step=step, max_hits=max_hits,
        max_entries=max_entries,
    )

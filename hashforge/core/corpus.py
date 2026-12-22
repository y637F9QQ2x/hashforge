"""Compressed export-name corpus and the hash database built from it.

Two gzip-compressed JSON formats are handled here:

``hashforge-exports`` (export-name corpus)::

    {"format": "hashforge-exports", "version": 1,
     "modules": {"kernel32.dll": ["CreateFileA", ...], ...}}

``hashforge-hashdb`` (hash database, the output of :class:`CorpusBuilder`)::

    {"format": "hashforge-hashdb", "version": 1,
     "algorithms": {"ror13": {"ec0e4e8e": "kernel32.dll!LoadLibraryA", ...}, ...},
     "collisions": {"ror13": {"<hex>": ["other.dll!Name", ...]}},
     "order": ["ror13", ...]}

``algorithms`` maps every 32-bit hash (8 lowercase hex digits) to the first
``module!export`` label that produced it; further labels with the same hash
are listed under ``collisions``.  The optional ``order`` lists the algorithm
names in their original order (JSON objects are written with sorted keys).

Loading is defensive: decompressed size, nesting, string lengths and entry
counts are capped and every structural problem raises :class:`CorpusError`.
In memory, a :class:`CorpusLookup` keeps its entries in sorted ``array``
objects with a bitmap pre-filter, so even a few hundred thousand entries cost
only a few megabytes.
"""

from __future__ import annotations

import gzip
import json
import re
import zlib
from array import array
from bisect import bisect_left, bisect_right
from typing import Callable, Collection, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

from . import jsonsafe
from .algorithms import MASK32, Algorithm, BUILTIN_ALGORITHMS, get_algorithm
from .errors import CorpusError, HashForgeError, shorten

__all__ = [
    "FORMAT_EXPORTS",
    "FORMAT_HASHDB",
    "FORMAT_VERSION",
    "MAX_DECOMPRESSED_BYTES",
    "MAX_COMPRESSED_BYTES",
    "MAX_MODULES",
    "MAX_LABELS",
    "MAX_ENTRIES",
    "MAX_ALGORITHMS",
    "MAX_BUILD_ENTRIES",
    "MAX_MODULE_NAME",
    "MAX_EXPORT_NAME",
    "ModuleExports",
    "CorpusLookup",
    "CorpusBuilder",
    "normalize_module_name",
    "is_valid_export_name",
    "split_label",
    "encode_exports",
    "decode_exports",
    "merge_exports",
    "remove_modules",
    "gunzip_capped",
    "loads_json",
]

FORMAT_EXPORTS = "hashforge-exports"
FORMAT_HASHDB = "hashforge-hashdb"
FORMAT_VERSION = 1

MAX_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_MODULES = 65536
MAX_LABELS = 4_000_000
MAX_ENTRIES = 16_000_000
#: Algorithms one hash database may hold (22 built-ins plus custom ones in practice).
MAX_ALGORITHMS = 4096
#: Hash entries (export names x algorithms) one in-memory lookup may be built or merged from.
MAX_BUILD_ENTRIES = 16_000_000
MAX_MODULE_NAME = 260
MAX_EXPORT_NAME = 1024
MAX_ALGORITHM_NAME = 64

ModuleExports = Tuple[str, List[str]]
ProgressCallback = Callable[[int, int], None]
#: Called now and then during a long load or merge; it may raise to abort the work.
CheckCallback = Callable[[], None]

#: Entries processed between two calls of a :data:`CheckCallback`.
_CHECK_EVERY = 1 << 16
#: Names hashed between two calls of a :data:`CheckCallback` while a lookup is built.
_BUILD_CHECK_EVERY = 1 << 10

_ALGORITHM_NAME_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")  # use fullmatch: "$" also matches before a final newline
_HEX_KEY_RE = re.compile(r"^[0-9A-Fa-f]{1,8}$")
_MASK64 = (1 << 64) - 1


def _typecode(minimum_size: int) -> str:
    for code in ("I", "L", "Q"):
        if array(code).itemsize >= minimum_size:
            return code
    raise RuntimeError("no suitable array typecode")  # pragma: no cover - every platform has 'Q'


_U32 = _typecode(4)
_U64 = _typecode(8)


# ---------------------------------------------------------------------------
# validation helpers
# ---------------------------------------------------------------------------

def _printable(text: str) -> bool:
    # rejects control and format characters, lone surrogates (not encodable as
    # UTF-8) and line or paragraph separators
    return text.isprintable()


def normalize_module_name(name: object) -> Optional[str]:
    """Return the canonical (stripped, lower-case) module name, or None if invalid."""
    if not isinstance(name, str):
        return None
    module = name.strip().lower()
    if not module or len(module) > MAX_MODULE_NAME:
        return None
    if "!" in module or "/" in module or "\\" in module or not _printable(module):
        return None
    return module


def is_valid_export_name(name: object) -> bool:
    """True for a non-empty, printable export name of at most 1024 characters."""
    return isinstance(name, str) and 0 < len(name) <= MAX_EXPORT_NAME and _printable(name)


def split_label(label: str) -> Tuple[str, str]:
    """Split ``"module!export"`` into ``(module, export)``; no ``!`` means no module."""
    module, sep, export = label.partition("!")
    if not sep:
        return "", label
    return module, export


def _valid_label(label: object) -> bool:
    return (
        isinstance(label, str)
        and 0 < len(label) <= MAX_MODULE_NAME + 1 + MAX_EXPORT_NAME
        and _printable(label)
    )


# ---------------------------------------------------------------------------
# gzip + JSON with hard caps
# ---------------------------------------------------------------------------

def gunzip_capped(blob: bytes, max_output: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    """Decompress a single-member gzip stream, refusing output above ``max_output``."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise CorpusError("compressed data must be bytes")
    if len(blob) > MAX_COMPRESSED_BYTES:
        raise CorpusError(f"compressed data is larger than {MAX_COMPRESSED_BYTES} bytes")
    decompressor = zlib.decompressobj(wbits=31)
    try:
        output = decompressor.decompress(bytes(blob), max_output + 1)
    except zlib.error as exc:
        raise CorpusError(f"invalid gzip data: {exc}") from None
    if len(output) > max_output or decompressor.unconsumed_tail:
        raise CorpusError(f"decompressed data exceeds {max_output} bytes")
    if not decompressor.eof:
        raise CorpusError("gzip data is truncated")
    if decompressor.unused_data:
        raise CorpusError("unexpected data after the gzip stream")
    return output


def loads_json(
    data: Union[bytes, str], *, max_containers: Optional[int] = None, too_dense: str = jsonsafe.TOO_DENSE
) -> object:
    """Parse JSON from untrusted input; every failure becomes :class:`CorpusError`.

    ``max_containers`` caps the objects and arrays the document may hold and
    ``too_dense`` is the message when it holds more (see :func:`~.jsonsafe.loads`).
    """
    return jsonsafe.loads(data, CorpusError, max_containers=max_containers, too_dense=too_dense)


def _dumps_gzip(document: object) -> bytes:
    """Serialise ``document``; refuses output the readers would reject as too large."""
    text = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(text) > MAX_DECOMPRESSED_BYTES:
        raise CorpusError(f"document would exceed {MAX_DECOMPRESSED_BYTES} bytes")
    blob = gzip.compress(text.encode("ascii"), compresslevel=9, mtime=0)
    if len(blob) > MAX_COMPRESSED_BYTES:
        raise CorpusError(f"compressed document would exceed {MAX_COMPRESSED_BYTES} bytes")
    return blob


def _check_envelope(document: object, expected_format: str) -> dict:
    if not isinstance(document, dict):
        raise CorpusError("top-level JSON value must be an object")
    if document.get("format") != expected_format:
        raise CorpusError(f"not a {expected_format} document")
    version = document.get("version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise CorpusError("missing or invalid version")
    if version != FORMAT_VERSION:
        raise CorpusError(f"unsupported {expected_format} version {version}")
    return document


# ---------------------------------------------------------------------------
# export-name corpus files
# ---------------------------------------------------------------------------

def merge_exports(*groups: Iterable[Tuple[str, Iterable[str]]]) -> List[ModuleExports]:
    """Union of several ``(module, exports)`` collections.

    Module names are normalised; invalid modules and names are dropped.  The
    result is sorted by module and each export list is sorted and de-duplicated,
    which makes the output deterministic.
    """
    merged: Dict[str, set] = {}
    for group in groups:
        for module, exports in group:
            canonical = normalize_module_name(module)
            if canonical is None:
                continue
            bucket = merged.setdefault(canonical, set())
            for export in exports:
                if is_valid_export_name(export):
                    bucket.add(export)
    return [(module, sorted(merged[module])) for module in sorted(merged) if merged[module]]


def remove_modules(modules: Iterable[Tuple[str, Iterable[str]]], names: Iterable[object]) -> Tuple[List[ModuleExports], List[str]]:
    """``modules`` without the modules named in ``names`` (compared after normalisation).

    Returns the remaining corpus (normalised as by :func:`merge_exports`) and
    the canonical names of the modules that were removed, in corpus order.
    """
    wanted = {canonical for canonical in (normalize_module_name(name) for name in names) if canonical is not None}
    kept: List[ModuleExports] = []
    removed: List[str] = []
    for module, exports in merge_exports(modules):
        if module in wanted:
            removed.append(module)
        else:
            kept.append((module, exports))
    return kept, removed


def encode_exports(modules: Iterable[Tuple[str, Iterable[str]]]) -> bytes:
    """Serialise an export-name corpus to gzip-compressed JSON.

    The JSON text is canonical (sorted, de-duplicated); the compressed bytes
    are reproducible for a given zlib implementation.  A corpus that
    :func:`decode_exports` would reject (too many modules or names, too large)
    raises :class:`CorpusError` instead of being written.
    """
    normalized = merge_exports(modules)
    if len(normalized) > MAX_MODULES:
        raise CorpusError(f"more than {MAX_MODULES} modules")
    if sum(len(names) for _, names in normalized) > MAX_LABELS:
        raise CorpusError(f"more than {MAX_LABELS} export names")
    document = {
        "format": FORMAT_EXPORTS,
        "version": FORMAT_VERSION,
        "modules": {module: names for module, names in normalized},
    }
    return _dumps_gzip(document)


def decode_exports(blob: bytes, *, max_decompressed: int = MAX_DECOMPRESSED_BYTES) -> List[ModuleExports]:
    """Parse a ``hashforge-exports`` blob; raises :class:`CorpusError` when malformed."""
    # a valid document holds the top-level object, "modules" and one list per module
    text = gunzip_capped(blob, max_decompressed)
    parsed = loads_json(
        text,
        max_containers=MAX_MODULES + 2,
        too_dense=f"the document holds more objects and arrays than a corpus of at most {MAX_MODULES} modules can",
    )
    document = _check_envelope(parsed, FORMAT_EXPORTS)
    modules = document.get("modules")
    if not isinstance(modules, dict):
        raise CorpusError("'modules' must be an object")
    if len(modules) > MAX_MODULES:
        raise CorpusError(f"more than {MAX_MODULES} modules")
    result: List[ModuleExports] = []
    total = 0
    for module, names in modules.items():
        canonical = normalize_module_name(module)
        if canonical is None or canonical != module:
            raise CorpusError(f"invalid module name {shorten(module)}")
        if not isinstance(names, list):
            raise CorpusError(f"exports of {shorten(module)} must be a list")
        total += len(names)
        if total > MAX_LABELS:
            raise CorpusError(f"more than {MAX_LABELS} export names")
        for name in names:
            if not is_valid_export_name(name):
                raise CorpusError(f"invalid export name in {shorten(module)}")
        result.append((module, list(names)))
    return result


# ---------------------------------------------------------------------------
# lookup
# ---------------------------------------------------------------------------

def _coerce_hash(value: object) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if 0 <= value <= MASK32:
        return value
    return None


class _HashIndex:
    """Sorted (hash -> packed payload) arrays plus a prefix bitmap pre-filter."""

    __slots__ = ("_keys", "_values", "_bitmap", "_shift")

    def __init__(self, packed: Sequence[int]) -> None:
        # ``packed`` items are (hash << 64) | (algorithm_id << 32) | label_id,
        # unique and sorted by (hash, algorithm_id); labels that share both
        # keep the order chosen by the caller.  Generators instead of lists:
        # no temporary list of one int object per entry next to ``packed``.
        self._keys = array(_U32, (item >> 64 for item in packed))
        self._values = array(_U64, (item & _MASK64 for item in packed))
        prefix_bits = 10
        while prefix_bits < 24 and (1 << prefix_bits) < 16 * len(packed):
            prefix_bits += 1
        self._shift = 32 - prefix_bits
        bitmap = bytearray(((1 << prefix_bits) + 7) >> 3)
        shift = self._shift
        for key in self._keys:
            prefix = key >> shift
            bitmap[prefix >> 3] |= 1 << (prefix & 7)
        self._bitmap = bytes(bitmap)

    def __len__(self) -> int:
        return len(self._keys)

    def maybe(self, value: int) -> bool:
        """Cheap pre-filter: False means ``value`` is certainly absent."""
        prefix = value >> self._shift
        return bool((self._bitmap[prefix >> 3] >> (prefix & 7)) & 1)

    def span(self, value: int) -> Tuple[int, int]:
        if not self.maybe(value):
            return 0, 0
        start = bisect_left(self._keys, value)
        return start, bisect_right(self._keys, value, start)

    def values(self, start: int, stop: int) -> array:
        return self._values[start:stop]

    def items(self) -> Iterator[Tuple[int, int]]:
        return zip(self._keys, self._values)


def _hash_algorithm(item: int) -> int:
    return item >> 32


def _sort_packed(packed: Iterable[int], *, unique: bool, check: Optional[CheckCallback] = None) -> List[int]:
    """Sort ``(hash << 64) | (algorithm_id << 32) | label_id`` ints by ``(hash, algorithm_id)``.

    The items are first spread over 256 buckets by the top byte of the hash,
    and each bucket is sorted on its own: no single C-level sort runs over
    millions of items (holding the GIL for seconds), and ``check()`` is called
    every 65,536 items.  With ``unique`` the items are already distinct and sorted
    whole (label ids grow in insertion order); otherwise duplicates are dropped
    and items that share a hash and an algorithm keep their given order.
    Raises :class:`HashForgeError` for an item whose hash is out of range.
    """
    buckets: List[List[int]] = [[] for _ in range(256)]
    for position, item in enumerate(packed):
        if check is not None and position and not position % _CHECK_EVERY:
            check()
        hash_value = item >> 64
        if item < 0 or hash_value > MASK32:
            raise HashForgeError("corpus entry out of range")
        buckets[hash_value >> 24].append(item)
    result: List[int] = []
    pending = 0
    for index, bucket in enumerate(buckets):
        pending += len(bucket)
        if check is not None and pending >= _CHECK_EVERY:
            check()
            pending = 0
        if unique:
            bucket.sort()
        else:
            bucket = sorted(dict.fromkeys(bucket), key=_hash_algorithm)
        result.extend(bucket)
        buckets[index] = []
    return result


class CorpusLookup:
    """Immutable hash database: ``(algorithm, 32-bit hash) -> module!export`` labels."""

    __slots__ = ("_algorithms", "_algorithm_ids", "_labels", "_index")

    def __init__(
        self,
        algorithms: Sequence[str],
        labels: Sequence[str],
        entries: Iterable[Tuple[int, int, int]],
    ) -> None:
        """Create a lookup from ``(hash, algorithm_index, label_index)`` triples.

        Labels that share a hash and an algorithm keep the order in which
        ``entries`` lists them; the first one is the primary label returned by
        :meth:`lookup`.  Duplicate triples are dropped.
        """
        self._set_names(algorithms, labels)
        n_algorithms = len(self._algorithms)
        n_labels = len(self._labels)
        packed: List[int] = []
        for hash_value, algorithm_id, label_id in entries:
            if not (0 <= hash_value <= MASK32 and 0 <= algorithm_id < n_algorithms and 0 <= label_id < n_labels):
                raise HashForgeError("corpus entry out of range")
            packed.append((hash_value << 64) | (algorithm_id << 32) | label_id)
        # Sorting on (hash, algorithm) alone is stable, so colliding labels stay
        # in the given order instead of being reordered by their label index
        # (which would change the primary label after a reload or a merge).
        self._index = _HashIndex(_sort_packed(packed, unique=False))

    def _set_names(self, algorithms: Iterable[str], labels: Iterable[str]) -> None:
        algorithm_list = list(algorithms)
        if len(set(algorithm_list)) != len(algorithm_list):
            raise HashForgeError("duplicate algorithm names")
        self._algorithms: Tuple[str, ...] = tuple(algorithm_list)
        self._algorithm_ids: Dict[str, int] = {name: i for i, name in enumerate(algorithm_list)}
        self._labels: Tuple[str, ...] = tuple(labels)

    # -- construction -----------------------------------------------------

    @classmethod
    def _from_sorted_packed(cls, algorithms: Sequence[str], labels: Sequence[str], packed: List[int]) -> "CorpusLookup":
        """Create a lookup from ``(hash << 64) | (algorithm_index << 32) | label_index`` ints.

        ``packed`` must be sorted and free of duplicates, so labels that share a
        hash and an algorithm are ordered by their index.  The algorithm and
        label indexes must be in range; only the hash range is checked here
        (on the smallest and the largest item, which bound every other one).
        """
        self = cls.__new__(cls)
        self._set_names(algorithms, labels)
        if packed and (packed[0] < 0 or packed[-1] >> 64 > MASK32):
            raise HashForgeError("corpus entry out of range")
        self._index = _HashIndex(packed)
        return self

    @classmethod
    def _from_packed(
        cls,
        algorithms: Sequence[str],
        labels: Sequence[str],
        packed: Iterable[int],
        check: Optional[CheckCallback] = None,
    ) -> "CorpusLookup":
        """Like the constructor, for packed ints whose algorithm and label indexes are in range."""
        self = cls.__new__(cls)
        self._set_names(algorithms, labels)
        self._index = _HashIndex(_sort_packed(packed, unique=False, check=check))
        return self

    @classmethod
    def empty(cls) -> "CorpusLookup":
        return cls((), (), ())

    @classmethod
    def from_mapping(
        cls,
        mapping: Mapping[str, Mapping[str, str]],
        collisions: Optional[Mapping[str, Mapping[str, Sequence[str]]]] = None,
        *,
        check: Optional[CheckCallback] = None,
    ) -> "CorpusLookup":
        """Build a lookup from ``{algorithm: {hex_hash: label}}`` (plus optional collisions).

        ``check()``, when given, is called every 65,536 entries; it may raise
        to abort the load.
        """
        if not isinstance(mapping, Mapping):
            raise CorpusError("'algorithms' must be an object")
        if collisions is not None and not isinstance(collisions, Mapping):
            raise CorpusError("'collisions' must be an object")
        if len(mapping) > MAX_ALGORITHMS or (collisions is not None and len(collisions) > MAX_ALGORITHMS):
            raise CorpusError(f"more than {MAX_ALGORITHMS} algorithms")
        algorithms: List[str] = []
        algorithm_ids: Dict[str, int] = {}
        labels: List[str] = []
        label_ids: Dict[str, int] = {}
        # packed (hash << 64) | (algorithm_id << 32) | label_id ints; the dict drops a
        # repeated entry at once (it costs no memory) and keeps the first-seen order
        entries: Dict[int, None] = {}
        added = 0

        def intern(label: object) -> int:
            if not _valid_label(label):
                raise CorpusError("invalid label")
            existing = label_ids.get(label)  # type: ignore[arg-type]
            if existing is not None:
                return existing
            if len(labels) >= MAX_LABELS:
                raise CorpusError(f"more than {MAX_LABELS} distinct labels")
            label_ids[label] = len(labels)  # type: ignore[index]
            labels.append(label)  # type: ignore[arg-type]
            return label_ids[label]  # type: ignore[index]

        def parse_key(key: object) -> int:
            if not isinstance(key, str) or not _HEX_KEY_RE.fullmatch(key):
                raise CorpusError(f"invalid hash key {shorten(key)}")
            return int(key, 16)

        def add(hash_value: int, algorithm_id: int, label: object) -> None:
            nonlocal added
            if added >= MAX_ENTRIES:
                raise CorpusError(f"more than {MAX_ENTRIES} entries")
            if check is not None and not added % _CHECK_EVERY:
                check()
            added += 1
            entries[(hash_value << 64) | (algorithm_id << 32) | intern(label)] = None

        for algorithm, table in mapping.items():
            if not isinstance(algorithm, str) or not _ALGORITHM_NAME_RE.fullmatch(algorithm):
                raise CorpusError(f"invalid algorithm name {shorten(algorithm)}")
            if not isinstance(table, Mapping):
                raise CorpusError(f"table for {shorten(algorithm)} must be an object")
            algorithm_id = len(algorithms)
            algorithm_ids[algorithm] = algorithm_id
            algorithms.append(algorithm)
            for key, label in table.items():
                add(parse_key(key), algorithm_id, label)
        if collisions:
            for algorithm, table in collisions.items():
                # a dict keeps this linear in the number of algorithms (list.index was quadratic)
                collision_id = algorithm_ids.get(algorithm) if isinstance(algorithm, str) else None
                if collision_id is None:
                    raise CorpusError(f"collisions for unknown algorithm {shorten(algorithm)}")
                if not isinstance(table, Mapping):
                    raise CorpusError(f"collisions for {shorten(algorithm)} must be an object")
                algorithm_id = collision_id
                for key, extra in table.items():
                    hash_value = parse_key(key)
                    if not isinstance(extra, list):
                        raise CorpusError("collision entries must be lists")
                    for label in extra:
                        add(hash_value, algorithm_id, label)
        return cls._from_packed(algorithms, labels, entries, check)

    @classmethod
    def from_bytes(
        cls,
        blob: bytes,
        *,
        max_decompressed: int = MAX_DECOMPRESSED_BYTES,
        check: Optional[CheckCallback] = None,
    ) -> "CorpusLookup":
        """Load a gzip-compressed ``hashforge-hashdb`` document.

        ``check()``, when given, is called before parsing and every 65,536
        entries; it may raise to abort the load.
        """
        if check is not None:
            check()
        document = _check_envelope(loads_json(gunzip_capped(blob, max_decompressed)), FORMAT_HASHDB)
        if "algorithms" not in document:
            raise CorpusError("missing 'algorithms'")
        algorithms = document["algorithms"]
        if isinstance(algorithms, dict) and len(algorithms) > MAX_ALGORITHMS:
            raise CorpusError(f"more than {MAX_ALGORITHMS} algorithms")
        order = document.get("order")
        if order is not None:
            if (
                not isinstance(order, list)
                or not isinstance(algorithms, dict)
                or not all(isinstance(name, str) for name in order)
                or len(set(order)) != len(order)
                or set(order) != set(algorithms)
            ):
                raise CorpusError("'order' does not match 'algorithms'")
            algorithms = {name: algorithms[name] for name in order}
        return cls.from_mapping(algorithms, document.get("collisions"), check=check)

    @classmethod
    def merge(
        cls,
        lookups: Iterable["CorpusLookup"],
        exclude: Collection[str] = (),
        *,
        check: Optional[CheckCallback] = None,
    ) -> "CorpusLookup":
        """Combine several lookups; algorithms with the same name are unified.

        Algorithms keep the order of the first lookup that names them, and
        when several labels share a hash under one algorithm, the labels of
        earlier lookups come first, so the first lookup keeps its primary
        labels.  Algorithms named in ``exclude`` are left out.  A result of
        more than :data:`MAX_BUILD_ENTRIES` entries raises :class:`CorpusError`
        before anything is combined.  ``check()``, when given, is called every
        65,536 entries; it may raise to abort the merge.
        """
        excluded = frozenset(exclude)
        sources = list(lookups)
        if sum(len(lookup) for lookup in sources) > MAX_BUILD_ENTRIES:
            # the plain total is an upper bound; count exactly only when it is over the budget
            planned = sum(lookup._count_entries(excluded, check) for lookup in sources)
            if planned > MAX_BUILD_ENTRIES:
                raise CorpusError(f"the merged lookup would hold {planned} hash entries, more than {MAX_BUILD_ENTRIES}")
        algorithms: List[str] = []
        algorithm_ids: Dict[str, int] = {}
        labels: List[str] = []
        label_ids: Dict[str, int] = {}
        # one packed int per entry (no tuple), remapped through small per-source tables
        packed: List[int] = []
        append = packed.append
        seen = 0
        for lookup in sources:
            for algorithm in lookup.algorithms:
                if algorithm not in algorithm_ids and algorithm not in excluded:
                    algorithm_ids[algorithm] = len(algorithms)
                    algorithms.append(algorithm)
            # source algorithm id -> merged algorithm tag (None: excluded)
            tags = [None if name in excluded else algorithm_ids[name] << 32 for name in lookup.algorithms]
            source_labels = lookup._labels
            label_map: List[int] = [-1] * len(source_labels)
            for hash_value, item in lookup._index.items():
                if check is not None and not seen % _CHECK_EVERY:
                    check()
                seen += 1
                tag = tags[item >> 32]
                if tag is None:
                    continue
                source_id = item & MASK32
                label_id = label_map[source_id]
                if label_id < 0:
                    label = source_labels[source_id]
                    label_id = label_ids.get(label, -1)
                    if label_id < 0:
                        label_id = label_ids[label] = len(labels)
                        labels.append(label)
                    label_map[source_id] = label_id
                append((hash_value << 64) | tag | label_id)
        return cls._from_packed(algorithms, labels, packed, check)

    # -- queries ----------------------------------------------------------

    @property
    def algorithms(self) -> Tuple[str, ...]:
        return self._algorithms

    def __len__(self) -> int:
        return len(self._index)

    def __repr__(self) -> str:
        return f"CorpusLookup(algorithms={len(self._algorithms)}, labels={len(self._labels)}, entries={len(self)})"

    def has_value(self, hash_val: int) -> bool:
        """True if any algorithm maps ``hash_val`` to a label."""
        value = _coerce_hash(hash_val)
        if value is None:
            return False
        start, stop = self._index.span(value)
        return stop > start

    def might_contain(self, hash_val: int) -> bool:
        """Fast check without a search; False means ``hash_val`` is certainly unknown.

        ``hash_val`` must already be an unsigned 32-bit integer.
        """
        return self._index.maybe(hash_val)

    def lookup_all(self, algo: str, hash_val: int) -> List[str]:
        """All labels whose ``algo`` hash equals ``hash_val`` (primary label first)."""
        algorithm_id = self._algorithm_ids.get(algo)
        value = _coerce_hash(hash_val)
        if algorithm_id is None or value is None:
            return []
        start, stop = self._index.span(value)
        labels = self._labels
        return [labels[item & MASK32] for item in self._index.values(start, stop) if item >> 32 == algorithm_id]

    def lookup(self, algo: str, hash_val: int) -> Optional[str]:
        """The primary label for ``(algo, hash_val)``, or None."""
        found = self.lookup_all(algo, hash_val)
        return found[0] if found else None

    def matches(self, hash_val: int) -> List[Tuple[str, str]]:
        """Every ``(algorithm, label)`` pair for ``hash_val`` across all algorithms."""
        value = _coerce_hash(hash_val)
        if value is None:
            return []
        start, stop = self._index.span(value)
        algorithms = self._algorithms
        labels = self._labels
        return [(algorithms[item >> 32], labels[item & MASK32]) for item in self._index.values(start, stop)]

    def iter_entries(self) -> Iterator[Tuple[int, str, str]]:
        """Yield ``(hash, algorithm, label)`` in hash order."""
        algorithms = self._algorithms
        labels = self._labels
        for key, item in self._index.items():
            yield key, algorithms[item >> 32], labels[item & MASK32]

    def _count_entries(self, excluded: Collection[str], check: Optional[CheckCallback] = None) -> int:
        """Number of entries whose algorithm is not in ``excluded``."""
        skipped = {algorithm_id for algorithm_id, name in enumerate(self._algorithms) if name in excluded}
        if not skipped:
            return len(self)
        count = 0
        for position, (_, item) in enumerate(self._index.items()):
            if check is not None and not position % _CHECK_EVERY:
                check()
            if item >> 32 not in skipped:
                count += 1
        return count

    # -- serialisation ----------------------------------------------------

    def _minimum_json_size(self) -> int:
        """A lower bound of the JSON text :meth:`to_bytes` writes, computed without building it.

        A primary entry takes at least ``"xxxxxxxx":"label",`` (label + 14
        characters), a collision at least ``"label",`` (label + 3).
        """
        lengths = [len(label) for label in self._labels]
        size = 0
        previous = -1
        for key, item in self._index.items():
            slot = (key << 32) | (item >> 32)
            size += lengths[item & MASK32] + (3 if slot == previous else 14)
            previous = slot
        return size

    def to_mapping(self) -> Tuple[Dict[str, Dict[str, str]], Dict[str, Dict[str, List[str]]]]:
        """Return ``(algorithms, collisions)`` in the on-disk layout."""
        primary: Dict[str, Dict[str, str]] = {name: {} for name in self._algorithms}
        collisions: Dict[str, Dict[str, List[str]]] = {}
        for key, algorithm, label in self.iter_entries():
            table = primary[algorithm]
            hex_key = f"{key:08x}"
            if hex_key in table:
                collisions.setdefault(algorithm, {}).setdefault(hex_key, []).append(label)
            else:
                table[hex_key] = label
        return primary, collisions

    def to_bytes(self) -> bytes:
        """Serialise to gzip-compressed ``hashforge-hashdb`` JSON (canonical key order).

        A database that :meth:`from_bytes` would reject (too many entries or
        labels or algorithms, too large) raises :class:`CorpusError` instead of
        being written.
        """
        if len(self._algorithms) > MAX_ALGORITHMS:
            raise CorpusError(f"more than {MAX_ALGORITHMS} algorithms")
        if len(self) > MAX_ENTRIES:
            raise CorpusError(f"more than {MAX_ENTRIES} entries")
        if len(self._labels) > MAX_LABELS:
            raise CorpusError(f"more than {MAX_LABELS} distinct labels")
        minimum = self._minimum_json_size()
        if minimum > MAX_DECOMPRESSED_BYTES:
            raise CorpusError(
                f"the hash database would take more than {minimum} bytes of JSON, more than the "
                f"{MAX_DECOMPRESSED_BYTES} bytes a database may hold; enable fewer algorithms or use a smaller corpus"
            )
        primary, collisions = self.to_mapping()
        document: Dict[str, object] = {
            "format": FORMAT_HASHDB,
            "version": FORMAT_VERSION,
            "algorithms": primary,
            "order": list(self._algorithms),
        }
        if collisions:
            document["collisions"] = collisions
        return _dumps_gzip(document)


# ---------------------------------------------------------------------------
# builder
# ---------------------------------------------------------------------------

AlgorithmSpec = Union[str, Algorithm]


def _resolve_algorithms(algorithms: Optional[Iterable[AlgorithmSpec]]) -> List[Algorithm]:
    if algorithms is None:
        return list(BUILTIN_ALGORITHMS.values())
    resolved: List[Algorithm] = []
    seen = set()
    for spec in algorithms:
        algorithm = get_algorithm(spec) if isinstance(spec, str) else spec
        if not isinstance(algorithm, Algorithm):
            raise TypeError("algorithms must be names or Algorithm objects")
        if algorithm.name in seen:
            raise HashForgeError(f"algorithm {algorithm.name!r} given twice")
        seen.add(algorithm.name)
        resolved.append(algorithm)
    return resolved


class CorpusBuilder:
    """Hash every ``module!export`` label of an export-name corpus.

    ``modules`` is a list of ``(module_name, [export_names])``.  Module names
    are normalised to lower case; invalid names are skipped and counted in
    :attr:`skipped`.  The first time a label is added fixes its position, and
    the earliest label wins when two names collide under one algorithm.
    """

    def __init__(
        self,
        modules: Iterable[Tuple[str, Iterable[str]]] = (),
        algorithms: Optional[Iterable[AlgorithmSpec]] = None,
        *,
        check: Optional[CheckCallback] = None,
    ) -> None:
        self._algorithms = _resolve_algorithms(algorithms)
        self._check = check
        self._labels: Dict[str, Tuple[str, str]] = {}
        self.skipped = 0
        self.hash_errors: Dict[str, int] = {}
        for module, exports in modules:
            self.add_module(module, exports)

    @property
    def algorithms(self) -> Tuple[str, ...]:
        return tuple(algorithm.name for algorithm in self._algorithms)

    @property
    def labels(self) -> Tuple[str, ...]:
        return tuple(self._labels)

    def add_module(self, module_name: str, exports: Iterable[str]) -> int:
        """Add the exports of one module; returns the number of new labels."""
        module = normalize_module_name(module_name)
        if module is None:
            self.skipped += 1
            return 0
        added = 0
        for export in exports:
            if not is_valid_export_name(export):
                self.skipped += 1
                continue
            label = f"{module}!{export}"
            if label in self._labels:
                continue
            if len(self._labels) >= MAX_LABELS:
                raise CorpusError(f"more than {MAX_LABELS} labels")
            self._labels[label] = (module, export)
            added += 1
        return added

    def build_lookup(
        self, on_progress: Optional[ProgressCallback] = None, check: Optional[CheckCallback] = None
    ) -> CorpusLookup:
        """Hash all labels with all algorithms and return the in-memory lookup.

        ``on_progress(done, total)`` is called after each algorithm and
        ``check()`` (default: the one given to the constructor), when given,
        after every 1,024 names of an algorithm and while the entries are
        sorted (an expensive
        custom algorithm can take seconds for 1,024 names); both may raise to
        abort the build.  Names an algorithm refuses (for example a custom
        program hitting its step limit) are skipped and counted per algorithm in
        :attr:`hash_errors`.

        More than :data:`MAX_BUILD_ENTRIES` hash entries (export names x
        algorithms) raise :class:`CorpusError` before anything is hashed.
        """
        if check is None:
            check = self._check
        planned = len(self._labels) * len(self._algorithms)
        if planned > MAX_BUILD_ENTRIES:
            raise CorpusError(
                f"{len(self._labels)} export names x {len(self._algorithms)} algorithms = {planned} hash entries, "
                f"more than {MAX_BUILD_ENTRIES}; enable fewer algorithms or use a smaller corpus"
            )
        labels = list(self._labels)
        pairs = [(export, module) for module, export in self._labels.values()]
        # one int per entry, (hash << 64) | (algorithm_id << 32) | label_id, instead of a tuple
        packed: List[int] = []
        append = packed.append
        self.hash_errors = {}
        total = len(self._algorithms)
        for algorithm_id, algorithm in enumerate(self._algorithms):
            failures = 0
            tag = algorithm_id << 32
            hash_pair = algorithm.hash if algorithm.uses_module else None
            hash_name = None if algorithm.uses_module else algorithm.name_hasher()
            for base in range(0, len(pairs), _BUILD_CHECK_EVERY):
                if check is not None and base:
                    check()
                chunk = enumerate(pairs[base:base + _BUILD_CHECK_EVERY], base)
                if hash_pair is not None:
                    for label_id, (export, module) in chunk:
                        try:
                            append((hash_pair(export, module) << 64) | tag | label_id)
                        except HashForgeError:
                            failures += 1
                else:
                    for label_id, (export, _module) in chunk:
                        try:
                            append((hash_name(export) << 64) | tag | label_id)  # type: ignore[misc]
                        except HashForgeError:
                            failures += 1
            if failures:
                self.hash_errors[algorithm.name] = failures
            if on_progress is not None:
                on_progress(algorithm_id + 1, total)
        # Every (algorithm, label) pair is hashed once, so there are no duplicates, and
        # label ids grow within each algorithm: a plain sort gives the (hash, algorithm)
        # order with colliding labels in the order they were added.
        ordered = _sort_packed(packed, unique=True, check=check)
        del packed, append
        return CorpusLookup._from_sorted_packed(self.algorithms, labels, ordered)

    def build(self) -> Dict[str, Dict[str, str]]:
        """``{algorithm: {hex_hash: "module!export"}}`` (primary label per hash)."""
        return self.build_lookup().to_mapping()[0]

    def to_bytes(self) -> bytes:
        """gzip-compressed JSON hash database (see the module docstring)."""
        return self.build_lookup().to_bytes()

from __future__ import annotations

import array
import random
import struct
import sys

import pytest

from hashforge.core import algorithms as A
from hashforge.core.corpus import CorpusBuilder
from hashforge.core.scanner import TableEntry, TableHit, scan_tables, scan_tables_with

NAMES = ["LoadLibraryA", "GetProcAddress", "VirtualAlloc", "VirtualFree", "ExitProcess", "Sleep", "WinExec"]
LOOKUP = CorpusBuilder([("kernel32.dll", NAMES)], ["ror13", "crc32"]).build_lookup()
HASHES = [A.ror13(name) for name in NAMES]


def _filler(rng: random.Random, size: int) -> bytes:
    # random words are practically never known hashes
    return bytes(rng.randrange(256) for _ in range(size))


def test_table_found_in_crafted_data():
    rng = random.Random(1)
    table = b"".join(struct.pack("<I", value) for value in HASHES[:5])
    data = _filler(rng, 0x10) + table + b"\x00" * 8 + _filler(rng, 0x20)
    hits = scan_tables(data, 4, LOOKUP, "ror13")
    assert len(hits) == 1
    hit = hits[0]
    assert (hit.offset, hit.count, hit.word_size, hit.end) == (0x10, 5, 4, 0x10 + 20)
    assert [entry.name for entry in hit.entries] == [f"kernel32.dll!{name}" for name in NAMES[:5]]
    assert [entry.offset for entry in hit.entries] == [0x10 + 4 * i for i in range(5)]
    assert hit.algorithms == ("ror13",)
    assert hit.entries[0] == TableEntry(0x10, HASHES[0], "ror13", "kernel32.dll!LoadLibraryA")


def test_wrong_algorithm_finds_nothing():
    data = b"".join(struct.pack("<I", value) for value in HASHES)
    assert scan_tables(data, 4, LOOKUP, "crc32") == []
    assert scan_tables(data, 4, LOOKUP, "unknown") == []


def test_qword_slots_require_zero_upper_half():
    slots = b"".join(struct.pack("<Q", value) for value in HASHES[:4])
    hits = scan_tables(slots, 8, LOOKUP, "ror13")
    assert len(hits) == 1 and hits[0].count == 4 and hits[0].word_size == 8
    dirty = b"".join(struct.pack("<II", value, 0x401000) for value in HASHES[:4])
    assert scan_tables(dirty, 8, LOOKUP, "ror13") == []
    # the same bytes read as dwords alternate hash / non-hash: no run of 3
    assert scan_tables(dirty, 4, LOOKUP, "ror13") == []


def test_big_endian_tables():
    data = b"".join(struct.pack(">I", value) for value in HASHES[:3])
    assert scan_tables(data, 4, LOOKUP, "ror13") == []
    assert scan_tables(data, 4, LOOKUP, "ror13", big_endian=True)[0].count == 3


def test_unaligned_tables_need_a_smaller_step():
    data = b"\x01" + b"".join(struct.pack("<I", value) for value in HASHES[:4]) + b"\x00\x00\x00"
    assert scan_tables(data, 4, LOOKUP, "ror13") == []
    hits = scan_tables(data, 4, LOOKUP, "ror13", step=1)
    assert [(hit.offset, hit.count) for hit in hits] == [(1, 4)]


def test_min_run_and_distinct_values():
    two = b"".join(struct.pack("<I", value) for value in HASHES[:2])
    assert scan_tables(two, 4, LOOKUP, "ror13") == []
    assert scan_tables(two, 4, LOOKUP, "ror13", min_run=2)[0].count == 2
    repeated = struct.pack("<I", HASHES[0]) * 6
    assert scan_tables(repeated, 4, LOOKUP, "ror13") == []
    mixed = repeated + b"".join(struct.pack("<I", value) for value in HASHES[1:3])
    assert scan_tables(mixed, 4, LOOKUP, "ror13")[0].count == 8


def test_runs_split_on_unknown_words_and_max_hits():
    word = lambda value: struct.pack("<I", value)  # noqa: E731
    data = b"".join(map(word, HASHES[:3])) + word(0x11111111) + b"".join(map(word, HASHES[3:7]))
    hits = scan_tables(data, 4, LOOKUP, "ror13")
    assert [(hit.offset, hit.count) for hit in hits] == [(0, 3), (16, 4)]
    assert len(scan_tables(data, 4, LOOKUP, "ror13", max_hits=1)) == 1
    many = (b"".join(map(word, HASHES[:3])) + word(0)) * 20
    assert len(scan_tables(many, 4, LOOKUP, "ror13", max_hits=5)) == 5
    assert len(scan_tables(many, 4, LOOKUP, "ror13", step=1, max_hits=7)) == 7


def test_short_and_empty_buffers():
    assert scan_tables(b"", 4, LOOKUP, "ror13") == []
    assert scan_tables(b"\x01\x02", 4, LOOKUP, "ror13") == []
    assert scan_tables(b"\x01" * 7, 8, LOOKUP, "ror13", step=2) == []


def test_accepts_buffer_types():
    data = b"".join(struct.pack("<I", value) for value in HASHES[:3])
    for buffer in (bytearray(data), memoryview(data)):
        assert scan_tables(buffer, 4, LOOKUP, "ror13")[0].count == 3
    words = array.array("I", HASHES[:3])
    if words.itemsize == 4 and sys.byteorder == "little":
        assert scan_tables(memoryview(words), 4, LOOKUP, "ror13")[0].count == 3


@pytest.mark.parametrize(
    "kwargs",
    [
        {"word_size": 2},
        {"word_size": 4, "min_run": 0},
        {"word_size": 4, "step": 3},
        {"word_size": 4, "step": 0},
        {"word_size": 4, "max_hits": 0},
    ],
)
def test_invalid_parameters(kwargs):
    word_size = kwargs.pop("word_size")
    with pytest.raises(ValueError):
        scan_tables(b"\x00" * 16, word_size, LOOKUP, "ror13", **kwargs)


def test_custom_resolver_and_multi_algorithm_hits():
    values = [A.ror13(NAMES[0]), A.crc32(NAMES[1]), A.ror13(NAMES[2])]
    data = b"".join(struct.pack("<I", value) for value in values)

    def resolve(value):
        found = LOOKUP.matches(value)
        return found[0] if found else None

    hit = scan_tables_with(data, 4, resolve)[0]
    assert hit.algorithms == ("ror13", "crc32")
    assert isinstance(hit, TableHit)


def test_fuzz_scanner_never_raises():
    rng = random.Random(0x5CA)
    for _ in range(2000):
        size = rng.randrange(0, 160)
        data = bytearray(_filler(rng, size))
        for _ in range(rng.randrange(0, 6)):
            if len(data) >= 4:
                position = rng.randrange(len(data) - 3)
                struct.pack_into("<I", data, position, rng.choice(HASHES))
        word_size = rng.choice((4, 8))
        step = rng.choice([s for s in (1, 2, 4, 8) if word_size % s == 0])
        min_run = rng.randrange(1, 5)
        hits = scan_tables(bytes(data), word_size, LOOKUP, "ror13", min_run=min_run, step=step,
                           big_endian=rng.random() < 0.2)
        for hit in hits:
            assert hit.count == len(hit.entries) >= min_run
            assert len({entry.value for entry in hit.entries}) >= min_run
            offsets = [entry.offset for entry in hit.entries]
            assert offsets == list(range(hit.offset, hit.offset + hit.count * word_size, word_size))
            assert all(LOOKUP.lookup("ror13", entry.value) == entry.name for entry in hit.entries)

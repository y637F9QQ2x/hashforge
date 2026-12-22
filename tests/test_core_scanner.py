from __future__ import annotations

import array
import random
import struct
import sys

import pytest

from hashforge.core import algorithms as A
from hashforge.core import scanner as SC
from hashforge.core.corpus import CorpusBuilder
from hashforge.core.scanner import MAX_TABLE_ENTRIES, TableEntry, TableHit, scan_tables, scan_tables_with

NAMES = ["LoadLibraryA", "GetProcAddress", "VirtualAlloc", "VirtualFree", "ExitProcess", "Sleep", "WinExec"]
LOOKUP = CorpusBuilder([("kernel32.dll", NAMES)], ["ror13", "crc32"]).build_lookup()
HASHES = [A.ror13(name) for name in NAMES]


def _resolve_ror13(value):
    label = LOOKUP.lookup("ror13", value)
    return None if label is None else ("ror13", label)


def _repeating(count):
    """``count`` dwords cycling through three known hashes (one endless table)."""
    return struct.pack(f"<{count}I", *(HASHES[index % 3] for index in range(count)))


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
        {"word_size": 4, "max_entries": 0},
        {"word_size": 4, "max_entries": True},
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


def _assert_contiguous(hits, start=0):
    assert hits and hits[0].offset == start
    for previous, following in zip(hits, hits[1:]):
        assert following.offset == previous.end


def test_long_runs_are_split_into_contiguous_tables():
    data = struct.pack("<15000I", *([HASHES[0], HASHES[1], HASHES[2]] * 5000))
    hits = scan_tables_with(data, 4, _resolve_ror13)
    assert all(hit.count <= MAX_TABLE_ENTRIES for hit in hits)
    assert [hit.count for hit in hits] == [4096, 4096, 4096, 2712]
    _assert_contiguous(hits)
    assert sum(hit.count for hit in hits) == 15000
    entries = [entry for hit in hits for entry in hit.entries]
    assert [entry.offset for entry in entries] == list(range(0, 15000 * 4, 4))
    assert all(hit.count == len(hit.entries) for hit in hits)


def test_total_entries_are_capped():
    data = struct.pack("<15000I", *([HASHES[0], HASHES[1], HASHES[2]] * 5000))
    capped = scan_tables_with(data, 4, _resolve_ror13, max_entries=10_000)
    assert sum(hit.count for hit in capped) <= 10_000
    assert [hit.count for hit in capped] == [4096, 4096, 1808]
    _assert_contiguous(capped)
    # a budget smaller than one table cuts that table at the budget
    assert [hit.count for hit in scan_tables(data, 4, LOOKUP, "ror13", max_entries=5)] == [5]
    # many short tables stop at the budget as well
    word = lambda value: struct.pack("<I", value)  # noqa: E731
    many = (b"".join(map(word, HASHES[:3])) + word(0)) * 50
    assert sum(hit.count for hit in scan_tables(many, 4, LOOKUP, "ror13", max_entries=7)) <= 7


def test_a_table_one_entry_longer_than_the_cap_loses_nothing():
    data = _repeating(MAX_TABLE_ENTRIES + 1)
    hits = scan_tables_with(data, 4, _resolve_ror13)
    assert [hit.count for hit in hits] == [MAX_TABLE_ENTRIES, 1]
    _assert_contiguous(hits)
    assert hits[1].entries[0].offset == MAX_TABLE_ENTRIES * 4
    assert hits[-1].end == len(data)


def test_table_cap_can_be_lowered(monkeypatch):
    monkeypatch.setattr(SC, "MAX_TABLE_ENTRIES", 4)
    hits = scan_tables_with(_repeating(10) + b"\x00" * 4 + _repeating(5), 4, _resolve_ror13)
    assert [(hit.offset, hit.count) for hit in hits] == [(0, 4), (16, 4), (32, 2), (44, 4), (60, 1)]


def test_should_stop_returns_the_tables_found_so_far(monkeypatch):
    monkeypatch.setattr(SC, "POLL_WORDS", 4)
    word = lambda value: struct.pack("<I", value)  # noqa: E731
    data = (b"".join(map(word, HASHES[:3])) + word(0)) * 10  # ten tables of three entries
    seen = []
    hits = scan_tables_with(data, 4, _resolve_ror13, progress=seen.append, should_stop=lambda: True)
    assert [(hit.offset, hit.count) for hit in hits] == [(0, 3)]
    assert seen == [16]

    calls = []

    def stop_on_second_poll():
        calls.append(None)
        return len(calls) >= 2

    hits = scan_tables_with(data, 4, _resolve_ror13, should_stop=stop_on_second_poll)
    assert [(hit.offset, hit.count) for hit in hits] == [(0, 3), (16, 3)]

    seen = []
    hits = scan_tables_with(data, 4, _resolve_ror13, progress=seen.append, should_stop=lambda: False)
    assert len(hits) == 10
    assert seen == list(range(16, len(data) + 1, 16))
    assert seen == sorted(seen) and seen[-1] <= len(data)


def test_should_stop_keeps_the_run_in_progress(monkeypatch):
    monkeypatch.setattr(SC, "POLL_WORDS", 4)
    data = b"".join(struct.pack("<I", value) for value in HASHES[:7] + HASHES[:1])
    hits = scan_tables_with(data, 4, _resolve_ror13, should_stop=lambda: True)
    assert [(hit.offset, hit.count) for hit in hits] == [(0, 4)]


def test_progress_with_a_smaller_step_stays_within_the_buffer(monkeypatch):
    monkeypatch.setattr(SC, "POLL_WORDS", 3)
    data = _repeating(30)
    seen = []
    scan_tables_with(data, 4, _resolve_ror13, step=1, progress=seen.append)
    assert seen and seen == sorted(seen) and seen[-1] <= len(data)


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


def test_a_miss_after_a_table_cut_at_the_cap_ends_the_table():
    # exactly MAX_TABLE_ENTRIES hits, a gap, then one isolated known hash: the lone
    # word is no "continuation" of the table and min_run must reject it
    data = _repeating(MAX_TABLE_ENTRIES) + bytes(12) + struct.pack("<I", HASHES[5])
    hits = scan_tables_with(data, 4, _resolve_ror13)
    assert [(hit.offset, hit.count) for hit in hits] == [(0, MAX_TABLE_ENTRIES)]


def test_a_budget_too_small_for_another_table_stops_the_scan():
    calls = []

    def counting(value):
        calls.append(value)
        return _resolve_ror13(value)

    data = _repeating(5) + bytes(4) + _repeating(10)
    hits = scan_tables_with(data, 4, counting, max_entries=7)
    assert [(hit.offset, hit.count) for hit in hits] == [(0, 5)]
    assert len(calls) == 6  # 2 entries left < min_run 3: nothing after the gap is read
    # a continuation of a table cut at the cap may still use the rest of the budget
    hits = scan_tables_with(_repeating(MAX_TABLE_ENTRIES + 2), 4, _resolve_ror13, max_entries=MAX_TABLE_ENTRIES + 2)
    assert [hit.count for hit in hits] == [MAX_TABLE_ENTRIES, 2]
    assert scan_tables_with(_repeating(10), 4, _resolve_ror13, max_entries=2) == []


def _tables(count):
    """``count`` tables of three entries, each followed by a zero word."""
    word = lambda value: struct.pack("<I", value)  # noqa: E731
    return (b"".join(map(word, HASHES[:3])) + word(0)) * count


def test_scan_reports_when_it_stops_at_the_hit_cap():
    hits = scan_tables_with(_tables(5), 4, _resolve_ror13, max_hits=2)
    assert isinstance(hits, SC.TableHits) and isinstance(hits, list)
    assert len(hits) == 2 and hits.truncated and hits.stop_reason == "max_hits"
    # a smaller step scans several phases: the cap still stops it and says so
    hits = scan_tables_with(_tables(5), 4, _resolve_ror13, max_hits=2, step=1)
    assert len(hits) == 2 and hits.stop_reason == "max_hits"


def test_complete_scan_is_not_truncated():
    hits = scan_tables_with(_tables(5), 4, _resolve_ror13)
    assert len(hits) == 5 and not hits.truncated and hits.stop_reason is None
    hits = scan_tables_with(_tables(5), 4, _resolve_ror13, step=2)
    assert len(hits) == 5 and hits.stop_reason is None
    assert scan_tables_with(b"", 4, _resolve_ror13).stop_reason is None
    assert scan_tables(_tables(2), 4, LOOKUP, "ror13", max_hits=1).stop_reason == "max_hits"


def test_scan_reports_the_entry_cap_and_should_stop(monkeypatch):
    hits = scan_tables_with(_tables(5), 4, _resolve_ror13, max_entries=7)
    assert len(hits) == 2 and hits.stop_reason == "max_entries"
    assert scan_tables_with(_repeating(10), 4, _resolve_ror13, max_entries=2).stop_reason == "max_entries"
    monkeypatch.setattr(SC, "POLL_WORDS", 4)
    hits = scan_tables_with(_tables(10), 4, _resolve_ror13, should_stop=lambda: True)
    assert len(hits) == 1 and hits.stop_reason == "should_stop"


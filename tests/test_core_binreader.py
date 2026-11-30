from __future__ import annotations

import array

import pytest

from hashforge.core.binreader import ByteReader
from hashforge.core.errors import ParseError

DATA = bytes(range(16)) + b"name\x00rest"


def test_integer_reads():
    reader = ByteReader(DATA)
    assert len(reader) == len(DATA)
    assert reader.u8(0x0F) == 0x0F
    assert reader.u16(1) == 0x0201
    assert reader.u16(1, big_endian=True) == 0x0102
    assert reader.u32(4) == 0x07060504
    assert reader.u32(4, big_endian=True) == 0x04050607
    assert reader.u64(8) == 0x0F0E0D0C0B0A0908
    assert reader.u64(8, big_endian=True) == 0x08090A0B0C0D0E0F
    assert reader.bytes_at(2, 3) == b"\x02\x03\x04"
    assert reader.bytes_at(len(DATA), 0) == b""


@pytest.mark.parametrize(
    "call",
    [
        lambda r: r.u8(-1),
        lambda r: r.u8(len(DATA)),
        lambda r: r.u16(len(DATA) - 1),
        lambda r: r.u32(len(DATA) - 3),
        lambda r: r.u64(len(DATA) - 7),
        lambda r: r.bytes_at(0, -1),
        lambda r: r.bytes_at(1, len(DATA)),
        lambda r: r.require(-5, 1),
        lambda r: r.cstring(len(DATA), 4),
        lambda r: r.cstring(0, 0),
        lambda r: r.cstring(16, 3),
        lambda r: r.cstring(21, 100),
    ],
)
def test_out_of_range_reads_raise_parse_error(call):
    with pytest.raises(ParseError):
        call(ByteReader(DATA))


def test_cstring():
    reader = ByteReader(DATA)
    assert reader.cstring(16, 4) == b"name"
    assert reader.cstring(16, 100) == b"name"
    assert reader.cstring(20, 1) == b""


def test_contains_and_buffer_types():
    reader = ByteReader(bytearray(DATA))
    assert reader.contains(0, len(DATA))
    assert not reader.contains(1, len(DATA))
    assert not reader.contains(-1, 1)
    words = ByteReader(memoryview(array.array("H", [0x0102, 0x0304])))
    assert len(words) == 4
    with pytest.raises(TypeError):
        ByteReader("text")  # type: ignore[arg-type]

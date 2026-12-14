from __future__ import annotations

import os
import random
import struct

import pytest

from _pe_builder import SECTION_RVA, build_pe
from hashforge.core import pe_exports as P
from hashforge.core.errors import ParseError
from hashforge.core.pe_exports import PeExports, parse_pe_exports


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_parse_synthetic_dll(pe32_plus):
    image = build_pe([b"LoadLibraryA", b"GetProcAddress", b"??0Foo@@QAE@XZ"], pe32_plus=pe32_plus)
    exports = parse_pe_exports(image.bytes())
    assert exports == PeExports(
        dll_name="TEST.dll",
        names=("LoadLibraryA", "GetProcAddress", "??0Foo@@QAE@XZ"),
        skipped=0,
        machine=0x8664 if pe32_plus else 0x14C,
        pe32_plus=pe32_plus,
    )
    assert parse_pe_exports(bytearray(image.data)).names == exports.names
    assert parse_pe_exports(memoryview(image.bytes())).names == exports.names


def test_image_without_exports():
    assert parse_pe_exports(build_pe(with_exports=False).bytes()).names == ()
    assert parse_pe_exports(build_pe(directory_count=0).bytes()).names == ()
    image = build_pe()
    # PE32+ optional header that ends right after NumberOfRvaAndSizes: no room for directory 0
    image.u16(image.coff + 16, 112)
    image.u16(image.coff + 2, 0)
    assert parse_pe_exports(image.bytes()).names == ()


def test_dll_name_is_optional_and_tolerant():
    assert parse_pe_exports(build_pe(dll_name=None).bytes()).dll_name == ""
    image = build_pe()
    image.u32(image.export_dir + 12, 0x7FFFFFF0)  # name RVA outside the image
    assert parse_pe_exports(image.bytes()).dll_name == ""
    assert parse_pe_exports(build_pe(dll_name=b"bad name.dll").bytes()).dll_name == ""


def test_invalid_names_are_skipped():
    image = build_pe([b"Good", b"has space", b"\xffbad", b"Fine"])
    image.u32(image.names_table + 4 * 3, 0x7FFFFFF0)  # fourth name RVA points nowhere
    exports = parse_pe_exports(image.bytes())
    assert exports.names == ("Good",)
    assert exports.skipped == 3


def test_name_without_terminator_is_skipped():
    image = build_pe([b"A" * (P.MAX_NAME_LENGTH + 10)])
    assert parse_pe_exports(image.bytes()).skipped == 1


def test_export_directory_in_header_area():
    image = build_pe([b"Alpha"])
    # copy the export directory into the (unused) end of the header area, RVA == file offset
    directory = image.data[image.export_dir:image.export_dir + 40]
    image.data[0x1C0:0x1E8] = directory
    image.u32(image.directories, 0x1C0)
    assert parse_pe_exports(image.bytes()).names == ("Alpha",)


@pytest.mark.parametrize(
    "patch, message",
    [
        (lambda image: image.data.__setitem__(slice(0, 2), b"ZM"), "MZ"),
        (lambda image: image.u32(0x3C, 0xFFFFFF), "outside"),
        (lambda image: image.data.__setitem__(slice(0x40, 0x44), b"PE\x00\x01"), "PE signature"),
        (lambda image: image.u16(image.coff + 2, 97), "too many sections"),
        (lambda image: image.u16(image.optional, 0x30B), "magic"),
        (lambda image: image.u16(image.coff + 16, 1), "too small"),
        (lambda image: image.u16(image.coff + 16, 100), "truncated"),
        (lambda image: image.u16(image.coff + 16, 0xFFFF), "outside"),
        (lambda image: image.u16(image.coff + 2, 40), "outside"),
        (lambda image: image.u32(image.directories, 0x80000000), "not inside any section"),
        (lambda image: image.u32(image.directories, SECTION_RVA + 0x1F0), "not backed"),
        (lambda image: image.u32(image.export_dir + 24, 0x10000), "claims"),
        (lambda image: image.u32(image.export_dir + 24, 0x1000), "not backed"),
        (lambda image: image.u32(image.export_dir + 32, 0x90000000), "not inside any section"),
    ],
)
def test_malformed_images(patch, message):
    image = build_pe()
    patch(image)
    with pytest.raises(ParseError, match=message):
        parse_pe_exports(image.bytes())


@pytest.mark.parametrize("size", [0, 1, 0x3F, 0x40, 0x44, 0x58])
def test_truncated_images(size):
    with pytest.raises(ParseError):
        parse_pe_exports(build_pe().bytes()[:size])


def test_rejects_non_buffers():
    with pytest.raises(TypeError):
        parse_pe_exports("MZ")  # type: ignore[arg-type]


def test_rva_mapper_rejects_negative_ranges():
    from hashforge.core.binreader import ByteReader

    mapper = P._RvaMapper(ByteReader(b"\x00" * 64), [], 64)
    assert mapper.offset(8, 4) == 8
    for rva, size in ((-1, 1), (0, -1)):
        with pytest.raises(ParseError, match="negative"):
            mapper.offset(rva, size)


def _old_decode_name(raw: bytes):
    """The original, byte-by-byte version of ``_decode_name`` (reference for the C-level check)."""
    if not raw or any(b < 0x21 or b > 0x7E for b in raw):
        return None
    return raw.decode("ascii")


def test_decode_name_matches_the_byte_by_byte_check():
    for value in range(256):
        assert P._decode_name(bytes([value])) == _old_decode_name(bytes([value])), value
    assert P._decode_name(b"") is None
    rng = random.Random(0xDEC)
    for _ in range(2000):
        if rng.random() < 0.5:
            raw = bytes(rng.randrange(0x21, 0x7F) for _ in range(rng.randrange(1, 40)))
            if rng.random() < 0.5:
                position = rng.randrange(len(raw))
                raw = raw[:position] + bytes([rng.randrange(256)]) + raw[position + 1:]
        else:
            raw = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 40)))
        assert P._decode_name(raw) == _old_decode_name(raw), raw


def test_check_is_called_while_reading_many_names():
    count = P.CHECK_EVERY * 2 + 5
    image = build_pe([b"N%d" % index for index in range(count)])
    calls = []
    exports = parse_pe_exports(image.bytes(), check=lambda: calls.append(None))
    assert len(exports.names) == count
    assert len(calls) == 2
    assert parse_pe_exports(build_pe().bytes(), check=lambda: calls.append(None)).names  # few names: no call
    assert len(calls) == 2

    class Stop(Exception):
        pass

    def abort():
        raise Stop()

    with pytest.raises(Stop):
        parse_pe_exports(image.bytes(), check=abort)


@pytest.mark.skipif(
    os.environ.get("HASHFORGE_REAL_BINARIES") != "1",
    reason="opt-in: parses an uncontrolled system binary (set HASHFORGE_REAL_BINARIES=1)",
)
def test_real_system_dll_when_available():
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "kernel32.dll")
    if not os.path.isfile(path):
        pytest.skip("no Windows system DLL on this machine")
    with open(path, "rb") as handle:
        exports = parse_pe_exports(handle.read())
    assert exports.dll_name.lower() == "kernel32.dll"
    assert {"LoadLibraryA", "GetProcAddress", "VirtualAlloc"} <= set(exports.names)
    assert exports.skipped == 0


def _mutate(data: bytes, rng: random.Random, image) -> bytes:
    buffer = bytearray(data)
    action = rng.randrange(6)
    if action == 0:
        for _ in range(rng.randrange(1, 10)):
            position = rng.randrange(len(buffer))
            buffer[position] ^= 1 << rng.randrange(8)
    elif action == 1:
        buffer = buffer[: rng.randrange(len(buffer) + 1)]
    elif action == 2:
        field = rng.choice(
            [0x3C, image.coff + 2, image.coff + 16, image.optional, image.directories, image.directories + 4,
             image.section_table + 8, image.section_table + 12, image.section_table + 16,
             image.section_table + 20, image.export_dir + 12, image.export_dir + 24, image.export_dir + 32,
             image.names_table]
        )
        width = rng.choice((2, 4))
        value = rng.choice([0, 1, 0x7F, 0xFFFF, 0xFFFFFFFF, rng.randrange(1 << 32), len(buffer), SECTION_RVA])
        struct.pack_into("<I" if width == 4 else "<H", buffer, field, value & ((1 << (8 * width)) - 1))
    elif action == 3:
        position = rng.randrange(len(buffer))
        buffer[position:position + 8] = bytes(rng.randrange(256) for _ in range(8))
    elif action == 4:
        buffer = bytearray(rng.randrange(256) for _ in range(rng.randrange(0, 512)))
        if rng.random() < 0.5 and len(buffer) >= 2:
            buffer[0:2] = b"MZ"
    else:
        buffer += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 64)))
    return bytes(buffer)


def test_fuzz_parser_only_raises_parse_error():
    rng = random.Random(0x9E)
    images = [build_pe(pe32_plus=True), build_pe(pe32_plus=False), build_pe([b"x%d" % i for i in range(40)])]
    parsed = 0
    for _ in range(3000):
        image = rng.choice(images)
        data = _mutate(image.bytes(), rng, image)
        try:
            exports = parse_pe_exports(data)
        except ParseError:
            continue
        parsed += 1
        assert isinstance(exports, PeExports)
        assert len(exports.names) <= P.MAX_EXPORT_NAMES
        assert all(name.isascii() and name.isprintable() and " " not in name for name in exports.names)
    assert parsed > 100


def test_aliased_name_pointers_decode_one_name_once():
    image = build_pe([b"SharedName"] + [b"Other%d" % index for index in range(299)])
    first = struct.unpack_from("<I", image.data, image.names_table)[0]
    for index in range(300):
        image.u32(image.names_table + index * 4, first)
    result = parse_pe_exports(image.bytes())
    assert result.names == ("SharedName",) and result.skipped == 0
    # distinct pointers to equal text are reported once as well; table order is kept
    duplicate = build_pe([b"Beta", b"Alpha", b"Beta"])
    assert parse_pe_exports(duplicate.bytes()).names == ("Beta", "Alpha")

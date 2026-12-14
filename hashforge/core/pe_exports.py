"""Extract exported function names from PE (DLL/EXE) images.

Only the pieces needed to read the export directory are parsed: the DOS
header, the COFF header, the optional header's data directories and the
section table (to map RVAs to file offsets).  Every offset and count read from
the file is validated before use; malformed images raise :class:`ParseError`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from .binreader import Buffer, ByteReader
from .errors import ParseError

__all__ = ["PeExports", "parse_pe_exports", "MAX_EXPORT_NAMES", "MAX_NAME_LENGTH", "MAX_SECTIONS", "CHECK_EVERY"]

MAX_EXPORT_NAMES = 0xFFFF          # name ordinals are 16-bit, so no valid image has more
MAX_NAME_LENGTH = 1024
MAX_DLL_NAME_LENGTH = 260
MAX_SECTIONS = 96                  # PE/COFF specification limit
CHECK_EVERY = 4096                 # names read between two calls of the ``check`` callback

_PE32_MAGIC = 0x10B
_PE32_PLUS_MAGIC = 0x20B
_SECTION_HEADER_SIZE = 40
_EXPORT_DIRECTORY_SIZE = 40
_NAME_BYTES = bytes(range(0x21, 0x7F))  # printable ASCII without the space


@dataclass(frozen=True)
class PeExports:
    """Names exported by one PE image (each distinct name once, in table order)."""

    dll_name: str
    names: Tuple[str, ...]
    skipped: int
    machine: int
    pe32_plus: bool


@dataclass(frozen=True)
class _Section:
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


class _RvaMapper:
    def __init__(self, reader: ByteReader, sections: List[_Section], size_of_headers: int) -> None:
        self._reader = reader
        self._sections = sections
        self._headers = min(size_of_headers, len(reader))

    def offset(self, rva: int, size: int = 1) -> int:
        """File offset of ``[rva, rva + size)``; the whole range must be backed by file data."""
        if rva < 0 or size < 0:
            raise ParseError("negative RVA or size")
        for section in self._sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta + size > section.raw_size:
                    raise ParseError(f"RVA {rva:#x} (+{size:#x}) is not backed by file data")
                offset = section.raw_offset + delta
                self._reader.require(offset, size)
                return offset
        if rva + size <= self._headers:
            return rva
        raise ParseError(f"RVA {rva:#x} is not inside any section")


def _decode_name(raw: bytes) -> Optional[str]:
    # translate() deletes every allowed byte in C; anything left over is not allowed
    if not raw or raw.translate(None, _NAME_BYTES):
        return None
    return raw.decode("ascii")


def parse_pe_exports(data: Buffer, *, check: Optional[Callable[[], None]] = None) -> PeExports:
    """Return the exported names of a PE image (an image without exports yields none).

    ``check()`` is called every :data:`CHECK_EVERY` names; it may raise to
    abort the parse (for example when the user cancels).
    """
    reader = ByteReader(data)
    if len(reader) < 0x40 or reader.bytes_at(0, 2) != b"MZ":
        raise ParseError("missing MZ header")
    pe_offset = reader.u32(0x3C)
    if reader.bytes_at(pe_offset, 4) != b"PE\x00\x00":
        raise ParseError("missing PE signature")
    coff = pe_offset + 4
    machine = reader.u16(coff)
    section_count = reader.u16(coff + 2)
    optional_size = reader.u16(coff + 16)
    if section_count > MAX_SECTIONS:
        raise ParseError(f"too many sections ({section_count})")
    optional = coff + 20
    reader.require(optional, optional_size)
    if optional_size < 2:
        raise ParseError("optional header is too small")
    magic = reader.u16(optional)
    if magic == _PE32_MAGIC:
        pe32_plus = False
        count_offset, directories_offset = 92, 96
    elif magic == _PE32_PLUS_MAGIC:
        pe32_plus = True
        count_offset, directories_offset = 108, 112
    else:
        raise ParseError(f"unknown optional header magic {magic:#x}")
    if optional_size < count_offset + 4:
        raise ParseError("optional header is truncated")
    size_of_headers = reader.u32(optional + 60)
    directory_count = reader.u32(optional + count_offset)

    sections: List[_Section] = []
    table = optional + optional_size
    reader.require(table, section_count * _SECTION_HEADER_SIZE)
    for index in range(section_count):
        header = table + index * _SECTION_HEADER_SIZE
        sections.append(
            _Section(
                virtual_address=reader.u32(header + 12),
                virtual_size=reader.u32(header + 8),
                raw_offset=reader.u32(header + 20),
                raw_size=reader.u32(header + 16),
            )
        )

    empty = PeExports(dll_name="", names=(), skipped=0, machine=machine, pe32_plus=pe32_plus)
    if directory_count < 1 or optional_size < directories_offset + 8:
        return empty
    export_rva = reader.u32(optional + directories_offset)
    export_size = reader.u32(optional + directories_offset + 4)
    if export_rva == 0 or export_size == 0:
        return empty

    mapper = _RvaMapper(reader, sections, size_of_headers)
    directory = mapper.offset(export_rva, _EXPORT_DIRECTORY_SIZE)
    name_rva = reader.u32(directory + 12)
    name_count = reader.u32(directory + 24)
    names_rva = reader.u32(directory + 32)
    if name_count > MAX_EXPORT_NAMES:
        raise ParseError(f"export directory claims {name_count} names")

    dll_name = ""
    if name_rva:
        try:
            raw = reader.cstring(mapper.offset(name_rva), MAX_DLL_NAME_LENGTH)
        except ParseError:
            raw = b""
        dll_name = _decode_name(raw) or ""

    # A dict keeps the first occurrence of every name: name pointers that alias
    # one string (or strings with equal text) yield a single str object.
    names: Dict[str, None] = {}
    decoded: Dict[int, Optional[str]] = {}
    skipped = 0
    if name_count:
        table_offset = mapper.offset(names_rva, name_count * 4)
        for index in range(name_count):
            if check is not None and index and index % CHECK_EVERY == 0:
                check()
            entry_rva = reader.u32(table_offset + index * 4)
            if entry_rva in decoded:
                name = decoded[entry_rva]
            else:
                try:
                    name = _decode_name(reader.cstring(mapper.offset(entry_rva), MAX_NAME_LENGTH))
                except ParseError:
                    name = None
                decoded[entry_rva] = name
            if name is None:
                skipped += 1
                continue
            names[name] = None
    return PeExports(dll_name=dll_name, names=tuple(names), skipped=skipped, machine=machine, pe32_plus=pe32_plus)

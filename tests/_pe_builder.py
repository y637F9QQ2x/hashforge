"""Programmatic builder for small PE images with an export directory (test fixtures)."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

FILE_ALIGNMENT = 0x200
SECTION_RVA = 0x1000
HEADERS_SIZE = 0x200


@dataclass
class PeImage:
    data: bytearray
    pe_offset: int
    coff: int
    optional: int
    optional_size: int
    directories: int
    section_table: int
    section_raw: int
    export_dir: int            # file offset of the export directory
    names_table: int           # file offset of AddressOfNames
    name_offsets: List[int] = field(default_factory=list)
    rva_to_offset: Dict[str, int] = field(default_factory=dict)

    def u16(self, offset: int, value: int) -> None:
        struct.pack_into("<H", self.data, offset, value)

    def u32(self, offset: int, value: int) -> None:
        struct.pack_into("<I", self.data, offset, value)

    def bytes(self) -> bytes:
        return bytes(self.data)


def build_pe(
    names: Sequence[bytes] = (b"AlphaFunc", b"BetaFunc", b"GammaFunc"),
    dll_name: Optional[bytes] = b"TEST.dll",
    pe32_plus: bool = True,
    machine: Optional[int] = None,
    with_exports: bool = True,
    directory_count: int = 16,
) -> PeImage:
    """Build a one-section DLL whose export table lists ``names`` (raw bytes, in order)."""
    optional_size = 240 if pe32_plus else 224
    directories_rel = 112 if pe32_plus else 96
    count_rel = 108 if pe32_plus else 92
    pe_offset = 0x40
    coff = pe_offset + 4
    optional = coff + 20
    section_table = optional + optional_size

    # --- section contents (RVA SECTION_RVA, file offset HEADERS_SIZE)
    body = bytearray()
    export_dir_rel = 0
    body += b"\x00" * 40
    count = len(names)
    functions_rel = len(body)
    body += b"\x00" * (4 * count)
    names_rel = len(body)
    body += b"\x00" * (4 * count)
    ordinals_rel = len(body)
    body += b"\x00" * (2 * count)
    dll_name_rel = len(body)
    if dll_name is not None:
        body += dll_name + b"\x00"
    name_rels = []
    for name in names:
        name_rels.append(len(body))
        body += name + b"\x00"
    while len(body) % FILE_ALIGNMENT:
        body += b"\x00"

    data = bytearray(HEADERS_SIZE + len(body))
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_offset)
    data[pe_offset:pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH", data, coff,
        machine if machine is not None else (0x8664 if pe32_plus else 0x14C),
        1, 0, 0, 0, optional_size, 0x2022,
    )
    struct.pack_into("<H", data, optional, 0x20B if pe32_plus else 0x10B)
    struct.pack_into("<I", data, optional + 60, HEADERS_SIZE)  # SizeOfHeaders
    struct.pack_into("<I", data, optional + count_rel, directory_count)
    export_size = len(body) if with_exports else 0
    export_rva = SECTION_RVA + export_dir_rel if with_exports else 0
    struct.pack_into("<II", data, optional + directories_rel, export_rva, export_size)

    struct.pack_into(
        "<8sIIIIIIHHI", data, section_table,
        b".edata", len(body), SECTION_RVA, len(body), HEADERS_SIZE, 0, 0, 0, 0, 0x40000040,
    )

    raw = HEADERS_SIZE
    data[raw:raw + len(body)] = body
    export_dir = raw + export_dir_rel
    struct.pack_into(
        "<IIHHIIIIIII", data, export_dir,
        0, 0, 0, 0,
        SECTION_RVA + dll_name_rel if dll_name is not None else 0,
        1, count, count,
        SECTION_RVA + functions_rel, SECTION_RVA + names_rel, SECTION_RVA + ordinals_rel,
    )
    for index, rel in enumerate(name_rels):
        struct.pack_into("<I", data, raw + functions_rel + 4 * index, SECTION_RVA + rel)
        struct.pack_into("<I", data, raw + names_rel + 4 * index, SECTION_RVA + rel)
        struct.pack_into("<H", data, raw + ordinals_rel + 2 * index, index)

    return PeImage(
        data=data,
        pe_offset=pe_offset,
        coff=coff,
        optional=optional,
        optional_size=optional_size,
        directories=optional + directories_rel,
        section_table=section_table,
        section_raw=raw,
        export_dir=export_dir,
        names_table=raw + names_rel,
        name_offsets=[raw + rel for rel in name_rels],
        rva_to_offset={"section": raw - SECTION_RVA},
    )

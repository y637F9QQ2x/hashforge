"""File helpers for the plugin commands: size-capped reads, atomic writes, directory listing.

They live outside ``core`` because the core does no file I/O.
"""

from __future__ import annotations

import os
import stat
from typing import List, Sequence

from .core.errors import ParseError

__all__ = ["read_capped", "atomic_write", "list_pe_files", "PE_EXTENSIONS", "MAX_FILE_BYTES", "MAX_DIRECTORY_FILES"]

MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_DIRECTORY_FILES = 16384  # System32 of Windows 11 alone holds more than 4,000 PE files
PE_EXTENSIONS = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl", ".efi")


def read_capped(path: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """Read a whole regular file, raising :class:`ParseError` if it is larger than ``max_bytes``.

    Directories, FIFOs and devices are refused before they are opened (opening
    a FIFO would block until a writer appears).
    """
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise ParseError(f"{os.path.basename(path)} is not a regular file")
    with open(path, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ParseError(f"{os.path.basename(path)} is larger than {max_bytes} bytes")
    return data


def atomic_write(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` through ``<path>.tmp`` and ``os.replace``.

    The target is never left half-written.  A failed write leaves only
    ``<path>.tmp`` behind, which the next write overwrites.  The new file gets
    the usual permissions for the user's umask.
    """
    target = os.path.abspath(path)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    temporary = target + ".tmp"
    with open(temporary, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, target)


def list_pe_files(
    directory: str,
    max_files: int = MAX_DIRECTORY_FILES,
    extensions: Sequence[str] = PE_EXTENSIONS,
) -> List[str]:
    """Regular files in ``directory`` (not recursive) with a PE-style extension.

    The result is sorted case-insensitively (names that differ only in case
    in code-point order, so the order never depends on the file system) and
    truncated to ``max_files``.
    """
    wanted = tuple(extension.lower() for extension in extensions)
    found: List[str] = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.name.lower().endswith(wanted):
                continue
            try:
                if not entry.is_file():
                    continue
            except OSError:
                continue
            found.append(entry.path)
    found.sort(key=lambda item: (os.path.basename(item).lower(), os.path.basename(item)))
    return found[:max_files]

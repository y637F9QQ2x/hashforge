"""Small, careful file helpers (size-capped reads, atomic writes, directory listing)."""

from __future__ import annotations

import os
import tempfile
from typing import List, Sequence

from .errors import ParseError

__all__ = ["read_capped", "atomic_write", "list_pe_files", "PE_EXTENSIONS", "MAX_FILE_BYTES", "MAX_DIRECTORY_FILES"]

MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_DIRECTORY_FILES = 16384  # System32 of Windows 11 alone holds more than 4,000 PE files
PE_EXTENSIONS = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl", ".efi")


def read_capped(path: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """Read a whole file, raising :class:`ParseError` if it is larger than ``max_bytes``."""
    with open(path, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ParseError(f"{os.path.basename(path)} is larger than {max_bytes} bytes")
    return data


def atomic_write(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` via a temporary file and ``os.replace``."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".hashforge-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def list_pe_files(
    directory: str,
    max_files: int = MAX_DIRECTORY_FILES,
    extensions: Sequence[str] = PE_EXTENSIONS,
) -> List[str]:
    """Regular files in ``directory`` (not recursive) with a PE-style extension.

    The result is sorted case-insensitively and truncated to ``max_files``.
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
    found.sort(key=lambda item: os.path.basename(item).lower())
    return found[:max_files]

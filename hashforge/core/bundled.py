"""Access to the export-name corpus shipped inside the package (``data/``)."""

from __future__ import annotations

import functools
import os
from typing import List, Tuple

from .corpus import decode_exports
from .fileio import read_capped

__all__ = ["bundled_exports_path", "load_bundled_exports", "BUNDLED_MAX_BYTES"]

BUNDLED_MAX_BYTES = 16 * 1024 * 1024


def bundled_exports_path() -> str:
    """Absolute path of ``<package>/data/exports.json.gz``."""
    package_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(package_dir, "data", "exports.json.gz")


@functools.lru_cache(maxsize=1)
def _load() -> Tuple[Tuple[str, Tuple[str, ...]], ...]:
    modules = decode_exports(read_capped(bundled_exports_path(), BUNDLED_MAX_BYTES))
    return tuple((module, tuple(names)) for module, names in modules)


def load_bundled_exports() -> List[Tuple[str, List[str]]]:
    """The bundled corpus as ``[(module, [exports])]`` (cached after the first call)."""
    return [(module, list(names)) for module, names in _load()]

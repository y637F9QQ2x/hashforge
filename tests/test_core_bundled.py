from __future__ import annotations

import gzip
import hashlib
import os
import re

import pytest

from _vectors import METASPLOIT_BLOCK_API
from hashforge.core.algorithms import get_algorithm
from hashforge.core.bundled import bundled_exports_path, load_bundled_exports
from hashforge.core.corpus import CorpusBuilder

PROVENANCE = os.path.join(os.path.dirname(bundled_exports_path()), "PROVENANCE.md")


def test_bundled_corpus_loads():
    modules = dict(load_bundled_exports())
    assert {"kernel32.dll", "ntdll.dll", "ws2_32.dll", "wininet.dll", "advapi32.dll"} <= set(modules)
    assert "LoadLibraryA" in modules["kernel32.dll"]
    assert "NtAllocateVirtualMemory" in modules["ntdll.dll"]


def test_bundled_corpus_returns_copies():
    first = load_bundled_exports()
    first[0][1].append("Injected")
    assert "Injected" not in load_bundled_exports()[0][1]


def test_provenance_matches_shipped_file():
    with open(PROVENANCE, encoding="utf-8") as handle:
        text = handle.read()
    with open(bundled_exports_path(), "rb") as handle:
        blob = handle.read()
    modules = load_bundled_exports()
    assert f"{len(modules)} modules" in text
    assert f"{sum(len(names) for _, names in modules):,} names" in text
    assert f"{len(blob):,} bytes" in text
    digests = re.findall(r"`([0-9a-f]{64})`", text)
    assert digests[0] == hashlib.sha256(blob).hexdigest()
    document = gzip.decompress(blob)
    assert digests[1] == hashlib.sha256(document).hexdigest()
    assert f"({len(document):,} bytes)" in text
    assert len(blob) < 1024 * 1024


@pytest.mark.parametrize("module, name, expected", METASPLOIT_BLOCK_API)
def test_metasploit_hashes_resolve_with_bundled_corpus(module, name, expected, bundled_lookup):
    assert f"{module}!{name}" in bundled_lookup.lookup_all("ror13_additive", expected)


@pytest.fixture(scope="module")
def bundled_lookup():
    return CorpusBuilder(load_bundled_exports(), [get_algorithm("ror13_additive")]).build_lookup()

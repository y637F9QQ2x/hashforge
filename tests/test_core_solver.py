from __future__ import annotations

import random

import pytest

from hashforge.core import algorithms as A
from hashforge.core.dsl import compile_program
from hashforge.core.solver import Identification, add_key_solve, identify, rotation_solve, xor_key_solve

NAMES = ["LoadLibraryA", "GetProcAddress", "VirtualAlloc", "CreateThread", "ExitProcess"]
SINGLE_INPUT = [algorithm for algorithm in A.BUILTIN_ALGORITHMS.values() if not algorithm.uses_module]


@pytest.mark.parametrize("algorithm", SINGLE_INPUT, ids=lambda algorithm: algorithm.name)
def test_xor_key_solve_recovers_synthetic_keys(algorithm):
    rng = random.Random(algorithm.name)
    hasher = algorithm.name_hasher()
    for _ in range(5):
        key = rng.randrange(1 << 32)
        pairs = [(name, hasher(name.encode()) ^ key) for name in NAMES]
        assert xor_key_solve(pairs, hasher) == key


def test_xor_key_solve_rejects_inconsistent_pairs():
    key = 0x1BADB002
    pairs = [(name, A.crc32(name) ^ key) for name in NAMES]
    pairs[3] = (pairs[3][0], pairs[3][1] ^ 1)
    assert xor_key_solve(pairs, A.crc32) is None
    assert xor_key_solve([], A.crc32) is None
    # with one pair any algorithm "fits"; the candidate is returned unverified
    assert xor_key_solve([("x", 0)], A.djb2) == A.djb2(b"x")
    assert xor_key_solve([(b"LoadLibraryA", 0xEC0E4E8E)], A.ror13) == 0


def test_add_key_solve():
    key = 0xFEDCBA98
    pairs = [(name, (A.fnv1a_32(name) + key) & 0xFFFFFFFF) for name in NAMES]
    assert add_key_solve(pairs, A.fnv1a_32) == key
    pairs[0] = (pairs[0][0], pairs[0][1] ^ 0x10)
    assert add_key_solve(pairs, A.fnv1a_32) is None
    assert add_key_solve([], A.fnv1a_32) is None


@pytest.mark.parametrize("bad", [-1, 1 << 32, True, "0x1"])
def test_solvers_validate_observed_values(bad):
    with pytest.raises(ValueError):
        xor_key_solve([("a", bad)], A.djb2)  # type: ignore[list-item]
    with pytest.raises(ValueError):
        xor_key_solve([("a", A.djb2(b"a")), ("b", bad)], A.djb2)  # type: ignore[list-item]
    with pytest.raises(ValueError):
        rotation_solve(bad, b"a")  # type: ignore[arg-type]


def test_rotation_solve_finds_ror13():
    assert 13 in rotation_solve(0xEC0E4E8E, b"LoadLibraryA")
    assert rotation_solve(0xEC0E4E8E, "LoadLibraryA") == rotation_solve(0xEC0E4E8E, b"LoadLibraryA")


def test_rotation_solve_every_amount():
    for n in range(1, 32):
        target = A.ror_n(b"GetProcAddress", n)
        found = rotation_solve(target, b"GetProcAddress")
        assert n in found
        assert all(A.ror_n(b"GetProcAddress", m) == target for m in found)
    assert rotation_solve(0x12345678, b"") == []  # empty name hashes to 0 for every rotation
    assert rotation_solve(0, b"") == list(range(1, 32))


def test_identify_plain_xor_add_and_rotation():
    plain = identify([("LoadLibraryA", 0xEC0E4E8E)], SINGLE_INPUT)
    assert Identification("ror13", "plain") in plain
    assert not any(result.method == "ror" and result.key == 13 for result in plain)  # duplicate suppressed

    key = 0x5A5A1234
    xored = [(name, A.djb2(name) ^ key) for name in NAMES[:2]]
    results = identify(xored, SINGLE_INPUT)
    assert Identification("djb2", "xor", key) in results

    added = [(name, (A.sdbm_upper(name) + 77) & 0xFFFFFFFF) for name in NAMES[:3]]
    assert Identification("sdbm_upper", "add", 77) in identify(added, SINGLE_INPUT)

    rotated = [(name, A.ror_n(name, 7)) for name in NAMES[:2]]
    results = identify(rotated, SINGLE_INPUT)
    assert Identification("ror7_add", "ror", 7) in results
    assert results[-1].describe() == "ror7_add (h = ror(h, 7) + c)"
    inconsistent = [rotated[0], (NAMES[1], A.ror_n(NAMES[1], 9))]
    assert not any(result.method == "ror" for result in identify(inconsistent, SINGLE_INPUT))


def test_identify_edge_cases():
    assert identify([], SINGLE_INPUT) == []
    # a single sample cannot determine a key
    single = identify([("LoadLibraryA", A.djb2("LoadLibraryA") ^ 1)], SINGLE_INPUT)
    assert all(result.method != "xor" for result in single)
    # module-dependent algorithms are skipped; failing custom algorithms are ignored
    strict = A.make_algorithm("strict", compile_program("h = h + c;", max_steps=3).hash)
    results = identify([("LoadLibraryA", 0x0726774C)], [A.get_algorithm("ror13_additive"), strict])
    assert results == []


def test_identification_descriptions():
    assert Identification("crc32", "plain").describe() == "crc32"
    assert Identification("crc32", "xor", 0xDEAD).describe() == "crc32 ^ 0x0000dead"
    assert Identification("djb2", "add", 1).describe() == "djb2 + 0x00000001"


def test_readme_identify_example_is_explained():
    import os
    import re

    from hashforge.core.config import parse_pairs

    readme = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md")
    with open(readme, encoding="utf-8") as handle:
        text = handle.read()
    example = re.search(r"Identify hash algorithm\.\.\.` \| Asks for samples such as `([^`]+)`", text)
    assert example is not None
    assert identify(parse_pairs(example.group(1)), A.BUILTIN_ALGORITHMS.values())

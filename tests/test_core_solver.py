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


# --------------------------------------------------------------------------- generalised rotation search

from _vectors import METASPLOIT_BLOCK_API  # noqa: E402
from hashforge.core.config import parse_custom_algorithms  # noqa: E402
from hashforge.core.solver import rotation_hash, split_sample  # noqa: E402
from hashforge.core.annotate import identify_report  # noqa: E402


def _entry_reproduces(result, pairs):
    """The custom-algorithm entry of ``result`` compiles and hashes every sample to its value."""
    entry = result.custom_algorithm()
    algorithms, errors = parse_custom_algorithms([entry], reserved=set(A.algorithm_names()))
    assert errors == [] and [algorithm.name for algorithm in algorithms] == [result.algorithm]
    hasher = algorithms[0].name_hasher()
    return all(hasher(split_sample(name)[0]) == value for name, value in pairs)


def test_rotation_hash_matches_the_generic_ror_hash():
    for n in (1, 7, 13, 31):
        assert rotation_hash(b"GetProcAddress", n) == A.ror_n(b"GetProcAddress", n)
        assert rotation_hash(b"GetProcAddress", n, terminator=1) == A.ror_n(b"GetProcAddress\x00", n)
        assert rotation_hash(b"ab", n, terminator=2) == A.ror_n(b"ab\x00\x00", n)
    h = 0
    for c in b"VirtualAlloc":
        h = A.rotate_right_32(h, 5) ^ c
    assert rotation_hash(b"VirtualAlloc", 5, "xor") == h


@pytest.mark.parametrize("combine", ["add", "xor"])
@pytest.mark.parametrize("transform", ["", "upper", "wide"])
@pytest.mark.parametrize("terminator", [False, True])
def test_identify_finds_every_rotation_variant_and_a_working_custom_entry(combine, transform, terminator):
    n = 11
    extra = (2 if transform == "wide" else 1) if terminator else 0
    pairs = [(name, rotation_hash(A.TRANSFORMS[transform](name), n, combine, extra)) for name in NAMES[:3]]
    results = [result for result in identify(pairs, SINGLE_INPUT) if result.method == "ror"]
    expected = f"ror{n}_{combine}" + ("_nul" if terminator else "") + (f"_{transform}" if transform else "")
    matching = [result for result in results if result.algorithm == expected]
    assert len(matching) == 1, results
    result = matching[0]
    assert (result.key, result.combine, result.transform, result.terminator) == (n, combine, transform, terminator)
    assert _entry_reproduces(result, pairs)


def test_identify_metasploit_function_hash_with_terminator():
    # block_api hashes the function name with its NUL byte; ror13 of "LoadLibraryA\0"
    pairs = [("LoadLibraryA", A.ror13(b"LoadLibraryA\x00")), ("GetProcAddress", A.ror13(b"GetProcAddress\x00"))]
    results = identify(pairs, SINGLE_INPUT)
    found = [result for result in results if result.algorithm == "ror13_add_nul"]
    assert found and found[0].custom_algorithm() == "ror13_add_nul: h = ror(h, 13) + c; final h = ror(h, 13);"
    assert found[0].describe() == "ror13_add_nul (h = ror(h, 13) + c, NUL terminator included)"
    assert _entry_reproduces(found[0], pairs)


def test_identify_does_not_repeat_the_upper_and_wide_builtins():
    upper = identify([("LoadLibraryA", A.ror13_upper("LoadLibraryA"))], SINGLE_INPUT)
    assert Identification("ror13_upper", "plain") in upper
    assert not any(result.algorithm == "ror13_add_upper" for result in upper)
    wide = identify([("KERNEL32.DLL", 0x6A4ABC5B)], SINGLE_INPUT)  # ReflectiveLoader's KERNEL32DLL_HASH
    assert Identification("ror13_wide", "plain") in wide
    assert not any(result.algorithm == "ror13_add_wide" for result in wide)


def test_wide_terminator_that_rotates_a_full_turn_is_not_reported_twice():
    pairs = [(name, rotation_hash(A.widen(name), 16)) for name in NAMES[:2]]
    names = [result.algorithm for result in identify(pairs, SINGLE_INPUT)]
    assert "ror16_add_wide" in names and "ror16_add_nul_wide" not in names


def test_identify_module_qualified_samples():
    pairs = [(f"{module}!{name}", value) for module, name, value in METASPLOIT_BLOCK_API[:3]]
    results = identify(pairs, A.BUILTIN_ALGORITHMS.values())
    assert Identification("ror13_additive", "plain") in results
    assert identify(pairs[:1], A.BUILTIN_ALGORITHMS.values())[0] == Identification("ror13_additive", "plain")
    keyed = [(name, value ^ 0x01020304) for name, value in pairs]
    assert Identification("ror13_additive", "xor", 0x01020304) in identify(keyed, A.BUILTIN_ALGORITHMS.values())
    # the other algorithms hash the export part of a module-qualified sample
    plain = identify([("kernel32.dll!LoadLibraryA", 0xEC0E4E8E)], SINGLE_INPUT)
    assert Identification("ror13", "plain") in plain
    # mixed samples: the module-dependent algorithm is not tried
    mixed = [pairs[0], ("GetProcAddress", 0x7802F749)]
    assert not any(result.algorithm == "ror13_additive" for result in identify(mixed, A.BUILTIN_ALGORITHMS.values()))


def test_split_sample():
    assert split_sample("kernel32.dll!LoadLibraryA") == (b"LoadLibraryA", b"kernel32.dll")
    assert split_sample(b"a!b!c") == (b"b!c", b"a")
    assert split_sample("LoadLibraryA") == (b"LoadLibraryA", None)
    assert split_sample("!Name") == (b"!Name", None)
    assert split_sample(" !Name") == (b" !Name", None)
    assert split_sample("mod!") == (b"mod!", None)


def test_identification_rotation_descriptions_and_entries():
    assert Identification("crc32", "plain").custom_algorithm() is None
    assert Identification("djb2", "xor", 1).custom_algorithm() is None
    assert Identification("ror7_add", "ror", 7).custom_algorithm() == "ror7_add: h = ror(h, 7) + c;"
    wide = Identification("ror9_xor_nul_wide", "ror", 9, "xor", "wide", True)
    assert wide.describe() == "ror9_xor_nul_wide (h = ror(h, 9) ^ c, UTF-16LE name, NUL terminator included)"
    assert wide.custom_algorithm() == "ror9_xor_nul_wide: h = ror(h, 9) ^ c; final h = ror(h, 18);"
    upper = Identification("ror3_add_upper", "ror", 3, "add", "upper")
    assert upper.describe() == "ror3_add_upper (h = ror(h, 3) + c, ASCII upper-cased name)"


@pytest.mark.parametrize("entry, transform", [
    ("ror7_add: h = ror(h, 7) + c;", ""),
    ("ror7_add_upper: h = ror(h, 7) + c;", "upper"),
    ("ror7_xor_nul: h = ror(h, 7) ^ c; final h = ror(h, 7);", ""),
])
def test_identify_does_not_repeat_a_custom_algorithm_with_the_generated_name(entry, transform):
    customs, errors = parse_custom_algorithms([entry], reserved=set(A.algorithm_names()))
    assert errors == [] and len(customs) == 1
    name = customs[0].name
    hasher = customs[0].name_hasher()
    pairs = [(sample, hasher(sample.encode())) for sample in NAMES[:3]]
    results = identify(pairs, SINGLE_INPUT + customs)
    assert [result for result in results if result.algorithm == name] == [Identification(name, "plain")]
    report = identify_report(pairs, results)
    assert f"- `{name}:" not in report  # no paste-ready entry whose name is already taken

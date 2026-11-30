from __future__ import annotations

import random
import zlib

import pytest

from _vectors import METASPLOIT_BLOCK_API
from hashforge.core import algorithms as A
from hashforge.core.errors import HashForgeError

MASK = 0xFFFFFFFF


def random_inputs(seed: int, count: int = 300):
    rng = random.Random(seed)
    for _ in range(count):
        yield bytes(rng.randrange(256) for _ in range(rng.randrange(0, 48)))


# --------------------------------------------------------------------------- known vectors

def test_ror13_known_vector():
    assert A.ror13(b"LoadLibraryA") == 0xEC0E4E8E


def test_ror13_additive_known_vector():
    assert A.ror13_additive(b"LoadLibraryA", b"kernel32.dll") == 0x0726774C


@pytest.mark.parametrize("module, name, expected", METASPLOIT_BLOCK_API)
def test_ror13_additive_matches_metasploit_constants(module, name, expected):
    assert A.ror13_additive(name, module) == expected
    assert A.ror13_additive(name.encode(), module.encode()) == expected


def test_ror13_additive_is_case_insensitive_for_module_only():
    assert A.ror13_additive("LoadLibraryA", "KERNEL32.DLL") == 0x0726774C
    assert A.ror13_additive("loadlibrarya", "kernel32.dll") != 0x0726774C


def test_crc32_matches_zlib():
    assert A.crc32(b"test") == zlib.crc32(b"test") & MASK
    assert A.crc32(b"123456789") == 0xCBF43926  # CRC-32/ISO-HDLC check value
    for data in random_inputs(1):
        assert A.crc32(data) == zlib.crc32(data) & MASK


def test_crc32_xor_out():
    assert A.crc32(b"test", 0xFFFFFFFF) == (zlib.crc32(b"test") ^ 0xFFFFFFFF) & MASK
    assert A.crc32(b"test", 0x12345678) == zlib.crc32(b"test") ^ 0x12345678
    for bad in (-1, 1 << 32, True, "1"):
        with pytest.raises(ValueError):
            A.crc32(b"x", bad)


def _djb2_reference(data: bytes) -> int:
    # Unbounded arithmetic, reduced once at the end (multiplication and
    # addition are compatible with reduction modulo 2**32).
    h = 5381
    for b in data:
        h = h * 33 + b
    return h % (1 << 32)


def test_djb2_known_vector_verified_independently():
    # The specification listed 0x0002B606, which is not djb2("hello"): the
    # unbounded computation gives 210714636441, i.e. 0x0F923099 mod 2**32.
    assert _djb2_reference(b"hello") == 0x0F923099
    assert A.djb2(b"hello") == 0x0F923099
    assert A.djb2(b"") == 5381
    for data in random_inputs(2):
        assert A.djb2(data) == _djb2_reference(data)


def test_fnv_known_vectors():
    assert A.fnv1a_32(b"") == 2166136261
    assert A.fnv1a_32(b"a") == 0xE40C292C
    assert A.fnv1a_32(b"foobar") == 0xBF9CF968
    assert A.fnv1_32(b"") == 2166136261
    assert A.fnv1_32(b"a") == 0x050C5D7E
    assert A.fnv1_32(b"foobar") == 0x31F0B262


def test_sdbm_matches_multiplicative_form():
    assert A.sdbm(b"") == 0
    assert A.sdbm(b"a") == 97
    for data in random_inputs(3):
        h = 0
        for b in data:
            h = (h * 65599 + b) % (1 << 32)
        assert A.sdbm(data) == h


def test_jenkins_one_at_a_time_known_vectors():
    assert A.jenkins_oaat(b"a") == 0xCA2E9442
    assert A.jenkins_oaat(b"The quick brown fox jumps over the lazy dog") == 0x519E91F5
    assert A.jenkins_oaat(b"") == 0


# --------------------------------------------------------------------------- helpers

def test_rotations():
    assert A.rotate_right_32(0x00000001, 1) == 0x80000000
    assert A.rotate_left_32(0x80000000, 1) == 0x00000001
    assert A.rotate_right_32(0x12345678, 0) == 0x12345678
    assert A.rotate_right_32(0x12345678, 32) == 0x12345678
    assert A.rotate_right_32(0x12345678, 36) == A.rotate_right_32(0x12345678, 4)
    assert A.rotate_left_32(0x1_12345678, 0) == 0x12345678  # input masked to 32 bits
    rng = random.Random(4)
    for _ in range(500):
        value = rng.randrange(1 << 32)
        n = rng.randrange(64)
        assert A.rotate_left_32(A.rotate_right_32(value, n), n) == value
        assert A.rotate_right_32(value, n) == A.rotate_left_32(value, 32 - (n % 32))


def test_ror_n_generalises_ror13():
    for data in random_inputs(5, 100):
        assert A.ror_n(data, 13) == A.ror13(data)
    assert A.ror_n(b"abc", 0) == (ord("a") + ord("b") + ord("c"))


def test_input_conversion():
    assert A.as_bytes("abc") == b"abc"
    assert A.as_bytes(bytearray(b"abc")) == b"abc"
    assert A.as_bytes(memoryview(b"abc")) == b"abc"
    assert A.as_bytes("\u00e9") == b"\xc3\xa9"
    with pytest.raises(TypeError):
        A.as_bytes(123)  # type: ignore[arg-type]
    assert A.upper_ascii(b"aZ\xe9") == b"AZ\xe9"
    assert A.widen(b"A\xe9") == b"A\x00\xe9\x00"
    assert A.widen("\u20ac") == b"\xac\x20"


@pytest.mark.parametrize(
    "base, upper, wide",
    [
        (A.ror13, A.ror13_upper, A.ror13_wide),
        (A.djb2, A.djb2_upper, A.djb2_wide),
        (A.fnv1_32, A.fnv1_32_upper, A.fnv1_32_wide),
        (A.fnv1a_32, A.fnv1a_32_upper, A.fnv1a_32_wide),
        (A.sdbm, A.sdbm_upper, A.sdbm_wide),
        (A.jenkins_oaat, A.jenkins_oaat_upper, A.jenkins_oaat_wide),
        (A.crc32, A.crc32_upper, A.crc32_wide),
    ],
)
def test_variants_apply_their_transform(base, upper, wide):
    for data in random_inputs(6, 80):
        assert upper(data) == base(data.upper())
        assert wide(data) == base(data.decode("latin-1").encode("utf-16-le"))
        assert 0 <= base(data) <= MASK
    assert upper("GetProcAddress") == base(b"GETPROCADDRESS")
    assert wide("kernel32") == base("kernel32".encode("utf-16-le"))


def test_crc32_variants_accept_xor_out():
    assert A.crc32_upper(b"abc", 1) == A.crc32(b"ABC") ^ 1
    assert A.crc32_wide(b"abc", 2) == A.crc32(b"a\x00b\x00c\x00") ^ 2


def test_block_api_module_normalisation_quirk():
    # bytes 0x61-0x7F are shifted down by 0x20, 0x80+ are left alone (signed compare)
    assert A.block_api_module_bytes(b"a{\x7f") == b"A\x00[\x00_\x00\x00\x00"
    assert A.block_api_module_bytes(b"\xe9") == b"\xe9\x00\x00\x00"
    assert A.block_api_module_bytes("k") == b"K\x00\x00\x00"


# --------------------------------------------------------------------------- registry

def test_registry_contents():
    names = A.algorithm_names()
    assert len(names) == 22
    assert names[0] == "ror13"
    for base in ("ror13", "crc32", "djb2", "fnv1_32", "fnv1a_32", "sdbm", "jenkins_oaat"):
        for suffix in ("", "_upper", "_wide"):
            assert base + suffix in names
    assert "ror13_additive" in names
    assert all(A.BUILTIN_ALGORITHMS[name].builtin for name in names)


def test_registry_algorithms_match_functions():
    for data in random_inputs(7, 50):
        assert A.get_algorithm("djb2_wide").hash(data) == A.djb2_wide(data)
        assert A.get_algorithm("crc32").hash(data) == A.crc32(data)
        assert A.get_algorithm("ror13_upper").name_hasher()(data) == A.ror13_upper(data)
    algo = A.get_algorithm("ror13_additive")
    assert algo.uses_module
    assert algo.hash("LoadLibraryA", "kernel32.dll") == 0x0726774C
    assert algo.hash(b"LoadLibraryA", b"kernel32.dll") == 0x0726774C
    with pytest.raises(HashForgeError):
        algo.name_hasher()


def test_unknown_algorithm():
    with pytest.raises(HashForgeError):
        A.get_algorithm("nope")


def test_algorithm_validation():
    with pytest.raises(ValueError):
        A.Algorithm(name="x", description="x")
    with pytest.raises(ValueError):
        A.Algorithm(name="x", description="x", func=A.ror13, module_func=A.ror13_additive)
    with pytest.raises(ValueError):
        A.Algorithm(name="x", description="x", func=A.ror13, transform="lower")
    custom = A.make_algorithm("mine", A.djb2, transform="upper")
    assert not custom.builtin and not custom.uses_module
    assert custom.description == "mine"
    assert custom.hash("abc") == A.djb2(b"ABC")


def test_module_hash_uses_real_characters_for_str_modules():
    algo = A.get_algorithm("ror13_additive")
    # a str module is widened from its characters, bytes are zero-extended
    assert algo.hash("f", "\u00e9.dll") == A.ror13_additive(b"f", "\u00e9.dll")
    assert algo.hash("f", "\u00e9.dll") != A.ror13_additive(b"f", "\u00e9.dll".encode("utf-8"))

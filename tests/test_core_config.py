from __future__ import annotations

import pytest

from hashforge.core import algorithms as A
from hashforge.core import config as K
from hashforge.core.errors import ParseError


@pytest.mark.parametrize(
    "text, expected",
    [("0x1F", 31), ("0X1f", 31), (" 42 ", 42), ("007", 7), ("4294967295", 0xFFFFFFFF), ("0xFFFFFFFF", 0xFFFFFFFF)],
)
def test_parse_u32(text, expected):
    assert K.parse_u32(text) == expected


@pytest.mark.parametrize("text", ["", "0x", "-1", "+1", "1_000", "0x100000000", "4294967296", "12345678901", "0x1g", "1.5", "abc"])
def test_parse_u32_rejects(text):
    with pytest.raises(ParseError):
        K.parse_u32(text)


def test_parse_u32_requires_text():
    with pytest.raises(ParseError):
        K.parse_u32(5)  # type: ignore[arg-type]


def test_parse_xor_key():
    assert K.parse_xor_key("") == 0
    assert K.parse_xor_key("   ") == 0
    assert K.parse_xor_key("0xdeadbeef") == 0xDEADBEEF
    with pytest.raises(ParseError, match="XOR key"):
        K.parse_xor_key("key")


def test_parse_custom_algorithms():
    entries = [
        "mydjb2: init 5381; h = h * 33 + c;",
        "ror13x_upper: h = ror(h, 13) + c;",
        " widesum_wide : h = h + c;",
        "no separator",
        "bad-name: h = c;",
        "ror13: h = c;",
        "mydjb2: h = c;",
        "broken: h = ;",
        "",
        42,
    ]
    algorithms, errors = K.parse_custom_algorithms(entries, reserved=set(A.algorithm_names()))
    assert [algorithm.name for algorithm in algorithms] == ["mydjb2", "ror13x_upper", "widesum_wide"]
    mydjb2, upper, wide = algorithms
    assert mydjb2.hash("LoadLibraryA") == A.djb2(b"LoadLibraryA")
    assert upper.hash("LoadLibraryA") == A.ror13_upper(b"LoadLibraryA")
    assert wide.hash("ab") == sum("ab".encode("utf-16-le"))
    assert mydjb2.description == "custom: init 5381; h = h * 33 + c;"
    assert len(errors) == 7
    assert errors[0].startswith("entry 4") and "invalid name" in errors[1]
    assert "already used" in errors[2] and "already used" in errors[3]
    assert errors[4].startswith("broken:")


def test_parse_pairs():
    pairs = K.parse_pairs(f"LoadLibraryA=0x0726774C, GetProcAddress=0x7802F749;\nExitProcess={0x56A2B5F0}")
    assert pairs == [("LoadLibraryA", 0x0726774C), ("GetProcAddress", 0x7802F749), ("ExitProcess", 0x56A2B5F0)]
    assert K.parse_pairs("  ??0Foo@@QAE@XZ=0x1  ") == [("??0Foo@@QAE@XZ", 1)]


@pytest.mark.parametrize(
    "text, message",
    [
        ("", "no samples"),
        (" ,; ", "no samples"),
        ("LoadLibraryA", "expected name=0xHASH"),
        ("=0x1", "expected name=0xHASH"),
        ("A=", "expected name=0xHASH"),
        ("A=0xZZ", "invalid hash of sample 1"),
        ("A=1,B=x", "invalid hash of sample 2"),
        ("A\x01B=1", "invalid name"),
        (",".join(f"f{i}=1" for i in range(K.MAX_PAIRS + 1)), "at most"),
        ("A=1 " * 20000, "too long"),
    ],
)
def test_parse_pairs_rejects(text, message):
    with pytest.raises(ParseError, match=message):
        K.parse_pairs(text)


def test_parse_pairs_requires_text():
    with pytest.raises(ParseError):
        K.parse_pairs(None)  # type: ignore[arg-type]


def test_select_algorithms():
    available = ["a", "b", "c"]
    assert K.select_algorithms([], available) == (["a", "b", "c"], [])
    assert K.select_algorithms(["c", " a ", "c", "", "zzz", 5], available) == (["c", "a"], ["zzz", "5"])


@pytest.mark.parametrize("requested", [[""], [" "], ["", "\t ", "\n"]])
def test_select_algorithms_with_only_blank_entries_enables_everything(requested):
    available = ["a", "b", "c"]
    assert K.select_algorithms(requested, available) == (["a", "b", "c"], [])
    # a blank entry beside a real one is still ignored
    assert K.select_algorithms(requested + ["b"], available) == (["b"], [])
    assert K.select_algorithms(requested + [5], available) == ([], ["5"])

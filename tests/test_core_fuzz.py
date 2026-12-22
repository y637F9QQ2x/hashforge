"""Seeded mutation fuzzing of the parsers that read user input or untrusted JSON.

Each parser gets at least 2,000 mutations (bit flips, truncation, insertion of
structural characters, inflated numbers). A parser may only return a value or
raise the plugin's own ParseError (DSLError and CorpusError are subclasses);
no assertion depends on time.
"""

from __future__ import annotations

import json
import random

import pytest

from hashforge.core import algorithms as A
from hashforge.core import config as K
from hashforge.core import jsonsafe
from hashforge.core.errors import ParseError

ITERATIONS = 2000

_JSON_SEEDS = [
    '{"format": "hashforge-exports", "version": 1, "modules": {"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]}}',
    '{"format": "hashforge-hashdb", "version": 1, "algorithms": {"ror13": {"ec0e4e8e": "k.dll!LoadLibraryA"}}}',
    '[1, 2.5, -3, true, false, null, "s\\u00e9", {"a": [[], {}]}]',
    '{"values": {"0726774c": [["ror13_additive", "kernel32.dll!LoadLibraryA"]]}, "comments": [[4198400, null]]}',
]
_PAIR_SEEDS = [
    "LoadLibraryA=0xEC0E4E8E, GetProcAddress=0x7C0DFCAA",
    "kernel32.dll!LoadLibraryA=0x0726774C;ntdll.dll!RtlExitUserThread=0x6F721347",
    "a=1 b=4294967295\tc=0x0",
]
_U32_SEEDS = ["0x1F", "4294967295", " 42 ", "0xFFFFFFFF", "007"]
_PROGRAM_SEEDS = [
    "mydjb2: init 5381; h = h * 33 + c;",
    "rol7xor_upper: h = rol(h, 7) ^ c;",
    "ror13_add_nul: h = ror(h, 13) + c; final h = ror(h, 13);",
    "oaat: h = h + c; h = h + shl(h, 10); h = h ^ shr(h, 6); final h = h + shl(h, 3);",
]
_STRUCTURE = '{}[]",:\\0123456789-+.eE !=;#()^|&~*xX_\n\t'


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randrange(1, 6)):
        choice = rng.randrange(6)
        if choice == 0 and chars:  # flip a bit of one character (kept in the BMP, no surrogates)
            index = rng.randrange(len(chars))
            flipped = ord(chars[index]) ^ (1 << rng.randrange(8))
            chars[index] = chr(flipped if not 0xD800 <= flipped <= 0xDFFF else 0x20)
        elif choice == 1 and chars:  # truncate
            del chars[rng.randrange(len(chars)):]
        elif choice == 2:  # insert structural characters
            index = rng.randrange(len(chars) + 1)
            chars[index:index] = rng.choice(_STRUCTURE) * rng.randrange(1, 4)
        elif choice == 3 and chars:  # delete a span
            start = rng.randrange(len(chars))
            del chars[start:start + rng.randrange(1, 8)]
        elif choice == 4:  # inflate a number
            index = rng.randrange(len(chars) + 1)
            chars[index:index] = "9" * rng.choice((10, 21, 40, 400))
        else:  # duplicate a slice (deeper nesting, more items)
            if chars:
                start = rng.randrange(len(chars))
                piece = chars[start:start + rng.randrange(1, 16)]
                chars[start:start] = piece * rng.randrange(1, 4)
    return "".join(chars)


def _inputs(seed: str, seeds):
    rng = random.Random(seed)
    for _ in range(ITERATIONS):
        yield _mutate(rng, rng.choice(seeds))


def test_jsonsafe_loads_fuzz():
    parsed = 0
    for text in _inputs("jsonsafe", _JSON_SEEDS):
        for data in (text, text.encode("utf-8", "surrogatepass")):
            try:
                jsonsafe.loads(data, ParseError, max_containers=64)
                parsed += 1
            except ParseError:
                pass
    assert parsed  # some mutations stay valid JSON


def test_jsonsafe_loads_agrees_with_json_on_what_it_accepts():
    for text in _inputs("jsonsafe-agree", _JSON_SEEDS):
        try:
            value = jsonsafe.loads(text, ParseError)
        except ParseError:
            continue
        assert value == json.loads(text)


def test_parse_pairs_fuzz():
    accepted = 0
    for text in _inputs("pairs", _PAIR_SEEDS):
        try:
            pairs = K.parse_pairs(text)
        except ParseError:
            continue
        accepted += 1
        assert 1 <= len(pairs) <= K.MAX_PAIRS
        for name, value in pairs:
            assert isinstance(name, str) and name and 0 <= value <= A.MASK32
    assert accepted


def test_parse_u32_fuzz():
    for text in _inputs("u32", _U32_SEEDS):
        try:
            value = K.parse_u32(text)
        except ParseError:
            continue
        assert 0 <= value <= A.MASK32


def test_parse_custom_algorithms_fuzz():
    compiled = 0
    reserved = set(A.algorithm_names())
    rng = random.Random("custom-entries")
    for text in _inputs("custom", _PROGRAM_SEEDS):
        entries = [text] if rng.randrange(2) else [text, rng.choice(_PROGRAM_SEEDS), 5, None]
        algorithms, errors = K.parse_custom_algorithms(entries, reserved)  # never raises
        assert len(algorithms) + len(errors) == len(entries)
        for algorithm in algorithms:
            compiled += 1
            assert algorithm.name not in reserved
            try:
                assert 0 <= algorithm.hash("LoadLibraryA") <= A.MASK32
            except ParseError:
                pass  # e.g. a mutated program over the step limit
    assert compiled


@pytest.mark.parametrize("bad", [None, 5, b"0x10", ["0x10"]])
def test_parsers_reject_non_text_with_parse_error(bad):
    with pytest.raises(ParseError):
        K.parse_u32(bad)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        K.parse_pairs(bad)  # type: ignore[arg-type]

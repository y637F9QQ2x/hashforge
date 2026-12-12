from __future__ import annotations

import json
import random
import types

import pytest

from hashforge.core import jsonsafe
from hashforge.core.corpus import CorpusBuilder, CorpusLookup, decode_exports, encode_exports
from hashforge.core.errors import CorpusError, ParseError


class _OwnError(ParseError):
    pass


def test_valid_documents_parse():
    assert jsonsafe.loads('{"a": [1, 2.5, "x", null, true]}') == {"a": [1, 2.5, "x", None, True]}
    assert jsonsafe.loads(b'["\\u00e9"]') == ["é"]
    assert jsonsafe.loads("[]") == []


@pytest.mark.parametrize("text", ["[" * 100000, "[]," * 200000, "[" * 100000 + "]" * 100000, "{}" * 50000])
def test_dense_containers_raise_parse_error(text):
    with pytest.raises(ParseError, match="objects and arrays"):
        jsonsafe.loads(text)


def test_brackets_inside_strings_do_not_count():
    label = "a" + "[" * 20000 + "{" * 20000
    document = json.dumps({"x": [label, "\\[", '"[[['], "y": {"z": []}})
    assert jsonsafe.loads(document) == json.loads(document)
    assert jsonsafe.containers_outside_strings(document) == 4


def test_deep_nesting_within_the_density_limit_is_a_parse_error():
    with pytest.raises(_OwnError, match="nesting"):
        jsonsafe.loads("[     " * 100000 + "]" * 100000, _OwnError)


def test_max_containers_lowers_the_limit():
    text = json.dumps({"a": [[1, 2], [3, 4]]})  # four containers
    assert jsonsafe.loads(text, max_containers=4) == {"a": [[1, 2], [3, 4]]}
    with pytest.raises(_OwnError, match="custom message"):
        jsonsafe.loads(text, _OwnError, max_containers=3, too_dense="custom message")


def test_errors_use_the_callers_class(monkeypatch):
    for bad in ("{", b"\xff", "NaN", "-" + "1" * 30, "[" * 2000 + "1" + "]" * 2000, 5):
        with pytest.raises(_OwnError):
            jsonsafe.loads(bad, _OwnError)  # type: ignore[arg-type]

    def exhausted(*args, **kwargs):
        raise MemoryError()

    monkeypatch.setattr(jsonsafe, "json", types.SimpleNamespace(loads=exhausted))
    with pytest.raises(_OwnError, match="too large"):
        jsonsafe.loads("[1]", _OwnError)


def _reference_count(text: str) -> int:
    """Left-to-right scan, one character at a time (slow, obviously correct).

    A backslash followed by a backslash or a quote is an escape (both characters are skipped);
    every other quote toggles between inside and outside a string.
    """
    count = 0
    inside = False
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and text[index + 1:index + 2] in ("\\", '"'):
            index += 2
            continue
        if char == '"':
            inside = not inside
        elif not inside and char in "{[":
            count += 1
        index += 1
    return count


def _random_json(rng: random.Random, depth: int = 0) -> object:
    choice = rng.randrange(5 if depth < 4 else 2)
    if choice == 0:
        return "".join(rng.choice('ab[]{}"\\:,') for _ in range(rng.randrange(0, 8)))
    if choice == 1:
        return rng.randrange(-5, 50)
    if choice == 2:
        return [_random_json(rng, depth + 1) for _ in range(rng.randrange(0, 4))]
    if choice == 3:
        return {str(_random_json(rng, 4)): _random_json(rng, depth + 1) for _ in range(rng.randrange(0, 4))}
    return None


def _containers(value: object) -> int:
    if isinstance(value, list):
        return 1 + sum(_containers(item) for item in value)
    if isinstance(value, dict):
        return 1 + sum(_containers(item) for item in value.values())
    return 0


def test_outside_strings_count_is_exact_for_valid_json():
    rng = random.Random(0x15)
    for _ in range(300):
        value = _random_json(rng)
        document = json.dumps(value)
        for chunk in (1, 2, 3, 5, 7, 64, 1 << 18):
            assert jsonsafe.containers_outside_strings(document, chunk) == _containers(value), (document, chunk)
    document = json.dumps({"k\\\"[": ["v\\\\", "[\\\"]", {"n": [1, {"m": "]{"}]}]})
    for chunk in range(1, len(document) + 2):
        assert jsonsafe.containers_outside_strings(document, chunk) == _reference_count(document) == 5


def test_outside_strings_count_is_independent_of_the_chunk_size():
    rng = random.Random(0x16)
    alphabet = '{}[]",:\\ab'
    for _ in range(400):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 80)))
        expected = _reference_count(text)
        for chunk in (1, 2, 3, 5, 7, 64):
            assert jsonsafe.containers_outside_strings(text, chunk) == expected, (text, chunk)
    with pytest.raises(ValueError):
        jsonsafe.containers_outside_strings("[]", 0)


def test_documents_written_by_the_plugin_still_load():
    # A corpus shaped like one imported from a folder of DLLs: many modules, many names each.
    rng = random.Random(0x17)
    written = [(f"module{index:02d}.dll", sorted({f"Export{rng.randrange(10 ** 6)}" for _ in range(300)}))
               for index in range(70)]
    modules = decode_exports(encode_exports(written))
    assert modules == written
    blob = CorpusBuilder([("kernel32.dll", ["LoadLibraryA", "GetProcAddress"])]).to_bytes()
    lookup = CorpusLookup.from_bytes(blob)
    assert lookup.lookup("ror13_additive", 0x0726774C) == "kernel32.dll!LoadLibraryA"
    with pytest.raises(CorpusError):
        CorpusLookup.from_bytes(b"not gzip")

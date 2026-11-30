from __future__ import annotations

import json
import random

import pytest

from hashforge.core import state as S
from hashforge.core.errors import ParseError
from hashforge.core.resolver import Match
from hashforge.core.state import ResolvedState

LLA = Match("ror13_additive", "kernel32.dll!LoadLibraryA")
GPA = Match("ror13", "kernel32.dll!GetProcAddress")


def _sample() -> ResolvedState:
    state = ResolvedState()
    state.record(0x0726774C, [LLA])
    state.record(0xEC0E4E8E, [GPA, LLA])
    state.record(0x1, [])
    state.record_comment(0x401000, 0x400F00)
    state.record_comment(0x402000, None)
    return state


def test_round_trip_and_helpers():
    state = _sample()
    assert bool(state) and not ResolvedState()
    restored = ResolvedState.from_json(state.to_json())
    assert restored == state
    assert restored.values[0xEC0E4E8E] == (GPA, LLA)
    assert 0x1 not in restored.values
    assert restored.inline_labels() == {0x0726774C: "kernel32!LoadLibraryA", 0xEC0E4E8E: "kernel32!GetProcAddress (+1)"}
    other = ResolvedState()
    other.record(0x99999999, [GPA])
    other.record_comment(0x500000, None)
    state.merge(other)
    assert 0x99999999 in state.values and (0x500000, None) in state.comments


def test_record_caps_matches():
    state = ResolvedState()
    state.record(5, [Match("a", f"m!{i}") for i in range(40)])
    assert len(state.values[5]) == S.MAX_MATCHES_PER_VALUE


def _document(**overrides):
    document = json.loads(_sample().to_json())
    document.update(overrides)
    return json.dumps(document)


@pytest.mark.parametrize(
    "text",
    [
        "{",
        "[]",
        json.dumps({"format": "other", "version": 1}),
        _document(version=2),
        _document(version=True),
        _document(values={}),
        _document(comments="x"),
        _document(values=[["0726774c"]]),
        _document(values=["0726774c"]),
        _document(values=[["726774c", [["a", "b"]]]]),
        _document(values=[["0726774C", [["a", "b"]]]]),
        _document(values=[[7, [["a", "b"]]]]),
        _document(values=[["0726774c", []]]),
        _document(values=[["0726774c", [["a", "b"]] * 17]]),
        _document(values=[["0726774c", "ab"]]),
        _document(values=[["0726774c", [["a"]]]]),
        _document(values=[["0726774c", [["bad name", "b"]]]]),
        _document(values=[["0726774c", [[1, "b"]]]]),
        _document(values=[["0726774c", [["a", ""]]]]),
        _document(values=[["0726774c", [["a", "x" * 3000]]]]),
        _document(values=[["0726774c", [["a", "line\nbreak"]]]]),
        _document(values=[["0726774c", [["a", 5]]]]),
        _document(values=[["0726774c", [["a", "b" + chr(0xD800)]]]]),
        _document(comments=[[1]]),
        _document(comments=[1]),
        _document(comments=[[-1, None]]),
        _document(comments=[[1 << 64, None]]),
        _document(comments=[[True, None]]),
        _document(comments=[[1, "x"]]),
    ],
)
def test_malformed_state_is_rejected(text):
    with pytest.raises(ParseError):
        ResolvedState.from_json(text)


def test_size_and_count_caps(monkeypatch):
    with pytest.raises(ParseError):
        ResolvedState.from_json(b"{}")  # type: ignore[arg-type]
    monkeypatch.setattr(S, "MAX_STATE_CHARS", 10)
    with pytest.raises(ParseError, match="too large"):
        ResolvedState.from_json(_sample().to_json())
    monkeypatch.setattr(S, "MAX_STATE_CHARS", 1 << 20)
    monkeypatch.setattr(S, "MAX_STATE_VALUES", 1)
    with pytest.raises(ParseError, match="too many"):
        ResolvedState.from_json(_sample().to_json())


def test_missing_lists_default_to_empty():
    state = ResolvedState.from_json(json.dumps({"format": S.STATE_FORMAT, "version": 1}))
    assert state == ResolvedState()


def test_fuzz_state_parser_only_raises_parse_error():
    rng = random.Random(0x57A7E)
    text = _sample().to_json()
    alphabet = '{}[]",:0123456789abcdefnul\\ -x'
    for _ in range(2500):
        chars = list(text)
        for _ in range(rng.randrange(1, 6)):
            action = rng.randrange(3)
            position = rng.randrange(len(chars))
            if action == 0:
                chars[position] = rng.choice(alphabet)
            elif action == 1:
                del chars[position]
            else:
                chars.insert(position, rng.choice(alphabet))
        try:
            state = ResolvedState.from_json("".join(chars))
        except ParseError:
            continue
        assert all(0 <= value <= 0xFFFFFFFF for value in state.values)

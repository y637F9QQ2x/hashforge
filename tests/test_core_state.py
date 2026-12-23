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
        # a trailing newline must not slip through the key and algorithm patterns
        _document(values=[["0726774c\n", [["a", "b"]]]]),
        _document(values=[["0726774c", [["ror13\n", "b"]]]]),
    ],
)
def test_malformed_state_is_rejected(text):
    with pytest.raises(ParseError):
        ResolvedState.from_json(text)


def test_size_and_count_caps(monkeypatch):
    with pytest.raises(ParseError):
        ResolvedState.from_json(b"{}")  # type: ignore[arg-type]
    text = _sample().to_json()  # written before the caps are lowered (the writer enforces them too)
    monkeypatch.setattr(S, "MAX_STATE_CHARS", 10)
    with pytest.raises(ParseError, match="too large"):
        ResolvedState.from_json(text)
    monkeypatch.setattr(S, "MAX_STATE_CHARS", 1 << 20)
    monkeypatch.setattr(S, "MAX_STATE_VALUES", 1)
    with pytest.raises(ParseError, match="too many"):
        ResolvedState.from_json(text)


def test_record_comment_refuses_beyond_the_count_cap(monkeypatch):
    monkeypatch.setattr(S, "MAX_STATE_COMMENTS", 3)
    state = ResolvedState()
    assert all(state.record_comment(0x1000 + i, None) for i in range(3))
    assert state.record_comment(0x1000, None) is True  # already recorded
    assert state.record_comment(0x2000, 0x2000) is False
    assert len(state.comments) == 3
    assert ResolvedState.from_json(state.to_json()) == state


def test_record_refuses_beyond_the_value_cap(monkeypatch):
    monkeypatch.setattr(S, "MAX_STATE_VALUES", 2)
    state = ResolvedState()
    assert state.record(1, [LLA]) is True and state.record(2, [GPA]) is True
    assert state.record(3, [LLA]) is False
    assert state.record(1, [GPA, LLA]) is True  # an existing value may still be replaced
    assert state.values == {1: (GPA, LLA), 2: (GPA,)}
    assert state.record(4, []) is False
    assert ResolvedState.from_json(state.to_json()) == state


def test_merge_goes_through_the_caps(monkeypatch):
    monkeypatch.setattr(S, "MAX_STATE_COMMENTS", 2)
    state = _sample()
    other = ResolvedState()
    other.record_comment(0x500000, None)
    assert state.merge(other) is False
    assert (0x500000, None) not in state.comments
    small = ResolvedState()
    assert small.merge(_sample()) is True and small == _sample()


def test_writer_stays_within_the_size_cap(monkeypatch):
    limit = 2000
    monkeypatch.setattr(S, "MAX_STATE_CHARS", limit)
    state = ResolvedState()
    results = []
    for i in range(200):
        results.append(state.record(0x10000 + i, [Match("ror13", f"module{i}.dll!Function{i}")]))
        results.append(state.record_comment(0x400000 + i, 0x400000))
    assert True in results and False in results  # the cap was reached and later entries refused
    assert len(state.values) < S.MAX_STATE_VALUES and len(state.comments) < S.MAX_STATE_COMMENTS
    text = state.to_json()
    assert len(text) <= limit
    assert ResolvedState.from_json(text) == state


def test_size_accounting_bounds_the_written_text():
    rng = random.Random(0x5123)
    state = ResolvedState()
    for _ in range(300):
        value = rng.randrange(1 << 32)
        if rng.random() < 0.6:
            matches = [Match(rng.choice(["ror13", "crc32_wide"]), f"m{rng.randrange(99)}.dll!F{rng.randrange(10**6)}")
                       for _ in range(rng.randrange(1, 4))]
            state.record(value, matches)
        else:
            state.record_comment(value, rng.choice([None, rng.randrange(1 << 48)]))
        assert len(state.to_json()) <= state._chars <= len(state.to_json()) + 2
    built = ResolvedState(values=dict(state.values), comments=set(state.comments))
    assert len(built.to_json()) <= built._chars <= len(built.to_json()) + 2


def test_loaded_state_size_is_an_upper_bound():
    text = json.dumps(
        {"format": S.STATE_FORMAT, "version": 1, "values": [["0726774c", [["a", "é" * 50 + "\U0001f600"]]]]},
        ensure_ascii=False,
    )
    state = ResolvedState.from_json(text)
    assert state._chars >= len(state.to_json())
    bare = ResolvedState.from_json(json.dumps({"format": S.STATE_FORMAT, "version": 1}))
    assert bare._chars >= len(bare.to_json())


def test_dense_empty_lists_are_refused_before_parsing():
    text = '{"format":"hashforge-state","version":1,"comments":[' + "[]," * 300000 + "[]]}"
    with pytest.raises(ParseError, match="objects and arrays"):
        ResolvedState.from_json(text)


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


def test_invalid_value_key_message_is_short():
    document = json.loads(_document())
    document["values"][0][0] = "x" * 5_000_000
    with pytest.raises(ParseError) as info:
        ResolvedState.from_json(json.dumps(document))
    assert len(str(info.value)) < 200 and "5000000 characters" in str(info.value)


def test_shorten_keeps_short_values_and_cuts_long_ones():
    from hashforge.core.errors import shorten

    assert shorten("abc") == "'abc'" and shorten(12) == "12"
    assert shorten("y" * 61) == repr("y" * 60) + "... (61 characters)"
    assert shorten(list(range(100))).endswith("characters)") and len(shorten(list(range(100)))) < 90


def test_record_keeps_the_counts_of_capped_matches():
    from hashforge.core.resolver import Matches

    capped = Matches([Match("a", f"m.dll!f{i}") for i in range(3)], total=40, labels=30)
    state = ResolvedState()
    assert state.record(0x12345678, capped)
    assert state.inline_labels()[0x12345678] == "m!f0 (+29)"
    # a plain tuple with the same matches does not drop the counts already stored
    assert state.record(0x12345678, tuple(capped))
    assert state.inline_labels()[0x12345678] == "m!f0 (+29)"
    # the saved text is unchanged by the counts
    assert ResolvedState.from_json(state.to_json()).values[0x12345678] == tuple(capped)


def test_record_keeps_the_algorithms_of_capped_matches():
    from hashforge.core.resolver import Matches

    capped = Matches([Match("a", "m.dll!f0")], total=3, labels=3, algorithms=["a", "b", "c"])
    state = ResolvedState()
    assert state.record(0x12345678, capped)
    assert state.values[0x12345678].algorithms == ("a", "b", "c")

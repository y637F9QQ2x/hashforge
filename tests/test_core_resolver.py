from __future__ import annotations

import threading

import pytest

from hashforge.core import algorithms as A
from hashforge.core.corpus import CorpusBuilder, CorpusLookup
from hashforge.core.resolver import IGNORED_VALUES, InlineRegistry, Match, Resolver, normalize_constant

LOOKUP = CorpusBuilder(
    [("kernel32.dll", ["LoadLibraryA", "GetProcAddress"]), ("kernelbase.dll", ["LoadLibraryA"])],
    ["ror13", "ror13_additive", "djb2"],
).build_lookup()


@pytest.mark.parametrize(
    "value, expected",
    [
        (0, 0),
        (0xFFFFFFFF, 0xFFFFFFFF),
        (-1, 0xFFFFFFFF),
        (-0x80000000, 0x80000000),
        (-0x80000001, None),
        (0xFFFFFFFF80000000, 0x80000000),
        (0xFFFFFFFFEC0E4E8E, 0xEC0E4E8E),
        (0xFFFFFFFF7FFFFFFF, None),
        (0x100000000, None),
        (1 << 64, None),
        (True, None),
        (1.0, None),
        ("1", None),
    ],
)
def test_normalize_constant(value, expected):
    assert normalize_constant(value) == expected


def test_resolve_known_values():
    resolver = Resolver(LOOKUP)
    assert resolver.resolve(0x0726774C) == (Match("ror13_additive", "kernel32.dll!LoadLibraryA"),)
    both = resolver.resolve(A.ror13("LoadLibraryA"))
    assert [match.label for match in both] == ["kernel32.dll!LoadLibraryA", "kernelbase.dll!LoadLibraryA"]
    assert both[0].module == "kernel32.dll" and both[0].export == "LoadLibraryA"
    # sign-extended forms resolve the same way
    assert resolver.resolve(0xFFFFFFFFEC0E4E8E) == both
    assert resolver.resolve(A.ror13("LoadLibraryA") - (1 << 32)) == both
    assert resolver.resolve("0x726774c") == ()
    assert resolver.resolve_word(0x0726774C) == ("ror13_additive", "kernel32.dll!LoadLibraryA")
    assert resolver.resolve_word(0x12345678) is None


def test_policy_filters():
    small = CorpusLookup.from_mapping({"x": {"00000010": "a.dll!small", "ffffffff": "a.dll!all_ones"}})
    assert Resolver(small).resolve(0x10) == ()
    assert Resolver(small, min_value=0).resolve(0x10) == (Match("x", "a.dll!small"),)
    assert 0xFFFFFFFF in IGNORED_VALUES
    assert Resolver(small, min_value=0).resolve(0xFFFFFFFF) == ()


def test_xor_key_and_algorithm_selection():
    key = 0x13371337
    resolver = Resolver(LOOKUP, xor_key=key)
    assert resolver.resolve(0x0726774C ^ key)[0].label == "kernel32.dll!LoadLibraryA"
    assert resolver.resolve(0x0726774C) == ()
    only_djb2 = Resolver(LOOKUP, algorithms=["djb2"])
    assert only_djb2.resolve(0x0726774C) == ()
    assert only_djb2.resolve_word(0x0726774C) is None  # known value, but only to a disabled algorithm
    assert only_djb2.resolve(A.djb2("GetProcAddress"))[0].algorithm == "djb2"
    assert Resolver(LOOKUP).algorithms == LOOKUP.algorithms


def test_order_cap_and_cache():
    labels = [f"m.dll!f{i}" for i in range(12)]
    lookup = CorpusLookup(("b", "a"), labels, [(0x55555555, i % 2, i) for i in range(12)])
    resolver = Resolver(lookup, algorithms=["a", "b"], max_matches=3)
    result = resolver.resolve(0x55555555)
    assert len(result) == 3 and all(match.algorithm == "a" for match in result)
    assert resolver.resolve(0x55555555) is result  # cached
    two = CorpusLookup(("a",), ["m.dll!x", "m.dll!y"], [(0x55555555, 0, 0), (0x66666666, 0, 1)])
    tiny = Resolver(two, cache_size=1)
    first = tiny.resolve(0x55555555)
    assert tiny.resolve(0x55555555) is first
    assert tiny.resolve(0x66666666) == (Match("a", "m.dll!y"),)  # evicts the first entry
    again = tiny.resolve(0x55555555)
    assert again == first and again is not first
    assert tiny.resolve(0x77777777) == ()


@pytest.mark.parametrize(
    "kwargs",
    [{"xor_key": -1}, {"xor_key": 1 << 32}, {"min_value": -1}, {"max_matches": 0}, {"cache_size": 0}],
)
def test_resolver_parameter_validation(kwargs):
    with pytest.raises(ValueError):
        Resolver(LOOKUP, **kwargs)


def test_inline_registry():
    registry = InlineRegistry()
    assert not registry.has_entries() and registry.lookup("v1", 1) is None
    registry.set_view("v1", {1: "one", 2: "two"})
    registry.set_view("v2", {3: "three"})
    assert registry.known(1) and registry.known(3) and not registry.known(4)
    assert registry.lookup("v1", 1) == "one" and registry.lookup("v2", 1) is None
    registry.update_view("v1", {4: "four"})
    assert registry.labels_for("v1") == {1: "one", 2: "two", 4: "four"}
    registry.update_view("v3", {})
    assert sorted(registry.views()) == ["v1", "v2"]
    registry.clear_view("v1")
    assert not registry.known(1) and registry.known(3)
    registry.set_view("v2", {})
    assert not registry.has_entries()
    registry.set_view("v1", {9: "nine"})
    registry.clear()
    assert not registry.has_entries() and registry.views() == []


def test_inline_registry_concurrent_updates():
    registry = InlineRegistry()
    errors = []

    def writer(view):
        for i in range(300):
            registry.update_view(view, {i: f"{view}-{i}"})

    def reader():
        for i in range(3000):
            try:
                if registry.known(i % 300):
                    registry.lookup("a", i % 300)
            except Exception as exc:  # pragma: no cover - would be a bug
                errors.append(exc)

    threads = [threading.Thread(target=writer, args=(view,)) for view in "abc"] + [threading.Thread(target=reader)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert len(registry.labels_for("a")) == 300 and registry.known(299)


def test_capped_matches_keep_the_full_counts():
    from hashforge.core.resolver import Matches, total_labels, total_matches

    labels = [f"m{i % 10}.dll!f{i % 10}" for i in range(20)]  # 20 matches, 10 distinct labels
    lookup = CorpusLookup(("a", "b"), labels, [(0x55555555, i % 2, i) for i in range(20)])
    result = Resolver(lookup, max_matches=8).resolve(0x55555555)
    assert isinstance(result, Matches) and isinstance(result, tuple)
    assert len(result) == 8 and result.total == 20 and result.labels == 10 and result.capped
    assert total_matches(result) == 20 and total_labels(result) == 10
    whole = Resolver(lookup, max_matches=20).resolve(0x55555555)
    assert len(whole) == 20 and whole.total == 20 and not whole.capped
    # plain sequences count what they hold
    assert total_matches([Match("a", "x"), Match("b", "x")]) == 2 and total_labels([Match("a", "x"), Match("b", "x")]) == 1
    assert Matches([Match("a", "x")], total=0).total == 1  # never below what the tuple holds

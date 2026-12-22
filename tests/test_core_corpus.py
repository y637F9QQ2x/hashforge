from __future__ import annotations

import gzip
import json
import os
import random
import time
import tracemalloc
import zlib

import pytest

from _vectors import METASPLOIT_BLOCK_API
from hashforge.core import algorithms as A
from hashforge.core import corpus as C
from hashforge.core import jsonsafe
from hashforge.core.corpus import CorpusBuilder, CorpusLookup
from hashforge.core.dsl import compile_program
from hashforge.core.errors import CorpusError, HashForgeError, ParseError

MODULES = [
    ("kernel32.dll", ["LoadLibraryA", "GetProcAddress", "VirtualAlloc"]),
    ("KERNELBASE.dll", ["LoadLibraryA", "VirtualProtect"]),
    ("ws2_32.dll", ["connect", "WSAStartup"]),
]


def _gz(document) -> bytes:
    return gzip.compress(json.dumps(document).encode(), mtime=0)


def _hashdb(algorithms, collisions=None, **extra) -> bytes:
    document = {"format": C.FORMAT_HASHDB, "version": 1, "algorithms": algorithms}
    if collisions is not None:
        document["collisions"] = collisions
    document.update(extra)
    return _gz(document)


# --------------------------------------------------------------------------- builder

def test_build_known_vectors():
    mapping = CorpusBuilder(MODULES).build()
    assert mapping["ror13"]["ec0e4e8e"] == "kernel32.dll!LoadLibraryA"
    assert mapping["ror13_additive"]["0726774c"] == "kernel32.dll!LoadLibraryA"
    assert mapping["ror13_additive"]["006b8029"] == "ws2_32.dll!WSAStartup"
    assert mapping["djb2"][f"{A.djb2(b'connect'):08x}"] == "ws2_32.dll!connect"
    assert set(mapping) == set(A.algorithm_names())
    assert all(len(key) == 8 for table in mapping.values() for key in table)


def test_builder_normalises_and_skips_invalid_names():
    builder = CorpusBuilder(
        [
            ("  NTDLL.DLL ", ["RtlExitUserThread", "", "bad\x00name", 42, "x" * 2000]),
            ("bad!module", ["A"]),
            ("dir/mod.dll", ["A"]),
            ("", ["A"]),
            (None, ["A"]),
        ]
    )
    assert builder.labels == ("ntdll.dll!RtlExitUserThread",)
    assert builder.skipped == 4 + 4
    assert builder.add_module("ntdll.dll", ["RtlExitUserThread"]) == 0  # duplicate label


def test_builder_algorithm_selection():
    assert CorpusBuilder(MODULES, ["djb2", "crc32"]).algorithms == ("djb2", "crc32")
    custom = A.make_algorithm("mine", compile_program("h = h + c;").hash)
    builder = CorpusBuilder(MODULES, [custom, A.get_algorithm("ror13")])
    assert builder.algorithms == ("mine", "ror13")
    assert builder.build_lookup().lookup("mine", sum(b"connect")) == "ws2_32.dll!connect"
    with pytest.raises(HashForgeError):
        CorpusBuilder(MODULES, ["ror13", "ror13"])
    with pytest.raises(HashForgeError):
        CorpusBuilder(MODULES, ["missing"])
    with pytest.raises(TypeError):
        CorpusBuilder(MODULES, [object()])  # type: ignore[list-item]


def test_builder_counts_names_an_algorithm_rejects():
    # body cost 3 per byte, so a 24-step budget admits names of up to 8 characters
    strict = A.make_algorithm("strict", compile_program("h = h + c;", max_steps=24).hash)
    builder = CorpusBuilder(MODULES, [strict, A.get_algorithm("djb2")])
    lookup = builder.build_lookup()
    long_names = [label for label in builder.labels if len(label.split("!")[1]) > 8]
    assert len(long_names) == 6
    assert builder.hash_errors == {"strict": len(long_names)}
    assert lookup.lookup("strict", sum(b"connect")) == "ws2_32.dll!connect"
    assert lookup.lookup("djb2", A.djb2(b"VirtualProtect")) == "kernelbase.dll!VirtualProtect"


def test_builder_counts_module_algorithm_failures():
    def picky(name: bytes, module) -> int:
        if name.startswith(b"Get"):
            raise HashForgeError("refused")
        return A.ror13_additive(name, module)

    algorithm = A.Algorithm(name="picky", description="test", module_func=picky)
    builder = CorpusBuilder(MODULES, [algorithm])
    lookup = builder.build_lookup()
    assert builder.hash_errors == {"picky": 1}
    assert lookup.lookup("picky", 0x0726774C) == "kernel32.dll!LoadLibraryA"


def test_build_progress_callback_and_abort():
    calls = []
    CorpusBuilder(MODULES, ["djb2", "sdbm"]).build_lookup(lambda done, total: calls.append((done, total)))
    assert calls == [(1, 2), (2, 2)]

    def abort(done, total):
        raise RuntimeError("stop")

    with pytest.raises(RuntimeError):
        CorpusBuilder(MODULES, ["djb2", "sdbm"]).build_lookup(abort)


def test_collisions_keep_every_label():
    lookup = CorpusBuilder(MODULES, ["ror13", "ror13_additive"]).build_lookup()
    plain = A.ror13(b"LoadLibraryA")
    assert lookup.lookup_all("ror13", plain) == ["kernel32.dll!LoadLibraryA", "kernelbase.dll!LoadLibraryA"]
    assert lookup.lookup("ror13", plain) == "kernel32.dll!LoadLibraryA"
    # module-dependent algorithm separates the two
    assert lookup.lookup_all("ror13_additive", 0x0726774C) == ["kernel32.dll!LoadLibraryA"]
    primary, collisions = lookup.to_mapping()
    assert collisions["ror13"][f"{plain:08x}"] == ["kernelbase.dll!LoadLibraryA"]
    assert "ror13_additive" not in collisions


def test_hashdb_round_trip_is_lossless_and_deterministic():
    builder = CorpusBuilder(MODULES)
    blob = builder.to_bytes()
    assert blob == CorpusBuilder(MODULES).to_bytes()
    restored = CorpusLookup.from_bytes(blob)
    original = builder.build_lookup()
    assert sorted(restored.iter_entries()) == sorted(original.iter_entries())
    assert restored.algorithms == original.algorithms
    assert len(restored) == len(original) == len(builder.labels) * 22


# --------------------------------------------------------------------------- lookup

def test_lookup_queries_and_bad_inputs():
    lookup = CorpusBuilder(MODULES, ["ror13", "djb2"]).build_lookup()
    value = A.ror13(b"GetProcAddress")
    assert lookup.has_value(value)
    assert lookup.matches(value) == [("ror13", "kernel32.dll!GetProcAddress")]
    for bad in (-1, 1 << 32, True, "ec0e4e8e", None, 1.0):
        assert lookup.lookup("ror13", bad) is None  # type: ignore[arg-type]
        assert lookup.matches(bad) == []  # type: ignore[arg-type]
        assert not lookup.has_value(bad)  # type: ignore[arg-type]
    assert lookup.lookup("unknown", value) is None
    assert lookup.lookup_all("unknown", value) == []
    assert "entries=" in repr(lookup)
    assert len(CorpusLookup.empty()) == 0 and CorpusLookup.empty().matches(0) == []


def test_lookup_matches_reference_dictionary():
    rng = random.Random(7)
    labels = [f"m{i % 7}.dll!f{i}" for i in range(3000)]
    entries = []
    reference = {}
    for label_id in range(len(labels)):
        for algorithm_id in range(3):
            value = rng.randrange(1 << 32) if rng.random() < 0.9 else rng.randrange(64)
            entries.append((value, algorithm_id, label_id))
            reference.setdefault(value, []).append((algorithm_id, label_id))
    lookup = CorpusLookup(("a", "b", "c"), labels, entries)
    for value, expected in reference.items():
        got = lookup.matches(value)
        assert sorted(got) == sorted((("a", "b", "c")[a], labels[l]) for a, l in set(expected))
    probes = [rng.randrange(1 << 32) for _ in range(3000)]
    for value in probes:
        assert lookup.has_value(value) == (value in reference)


def test_lookup_constructor_validation():
    with pytest.raises(HashForgeError):
        CorpusLookup(("a", "a"), ["x"], [])
    for bad in [(1 << 32, 0, 0), (-1, 0, 0), (1, 1, 0), (1, 0, 1)]:
        with pytest.raises(HashForgeError):
            CorpusLookup(("a",), ["x"], [bad])
    # duplicate triples collapse
    assert len(CorpusLookup(("a",), ["x"], [(5, 0, 0), (5, 0, 0)])) == 1


def test_merge_unifies_algorithms_and_labels():
    first = CorpusBuilder(MODULES[:1], ["ror13"]).build_lookup()
    second = CorpusBuilder(MODULES[1:], ["ror13", "djb2"]).build_lookup()
    empty_algorithm = CorpusLookup(("extra",), [], [])
    merged = CorpusLookup.merge([first, second, empty_algorithm])
    assert merged.algorithms == ("ror13", "djb2", "extra")
    assert merged.lookup_all("ror13", A.ror13(b"LoadLibraryA")) == [
        "kernel32.dll!LoadLibraryA",
        "kernelbase.dll!LoadLibraryA",
    ]
    assert merged.lookup("djb2", A.djb2(b"connect")) == "ws2_32.dll!connect"
    assert len(merged) == len(first) + len(second)


def test_reload_and_merge_keep_the_primary_label():
    # Under "x" both names collide and the first one added is the primary label.  Under "w"
    # the second name has the smaller hash, so a reader meets it first; that must not
    # change the order under "x".
    w = A.make_algorithm("w", lambda data: 0x100 if data == b"Second" else 0x200)
    x = A.make_algorithm("x", lambda data: 0x12345678)
    original = CorpusBuilder([("a.dll", ["First"]), ("b.dll", ["Second"])], [w, x]).build_lookup()
    expected = ["a.dll!First", "b.dll!Second"]
    assert original.lookup_all("x", 0x12345678) == expected
    reloaded = CorpusLookup.from_bytes(original.to_bytes())
    for copy in (reloaded, CorpusLookup.merge([original]), CorpusLookup.merge([original, CorpusLookup.empty()])):
        assert copy.lookup_all("x", 0x12345678) == expected
        assert copy.lookup("x", 0x12345678) == "a.dll!First"
    assert reloaded.to_bytes() == original.to_bytes()


def _forwarded_exports():
    """Synthetic modules whose export names overlap, as forwarded exports do between system DLLs.

    The same name in several modules collides under every algorithm that hashes the name only,
    and each module lists its names in its own shuffled order.
    """
    rng = random.Random(0x5EED)
    names = [f"Synth{kind}{index:03d}" for kind in ("Reg", "Open", "Query") for index in range(150)]
    modules = []
    for module in ("alpha.dll", "beta.dll", "gamma.dll"):
        chosen = [name for name in names if rng.random() < 0.8]
        rng.shuffle(chosen)
        modules.append((module, chosen))
    return modules


def test_reload_and_merge_keep_label_order_of_colliding_names():
    original = CorpusBuilder(_forwarded_exports()).build_lookup()
    keys = {(value, algorithm) for value, algorithm, _ in original.iter_entries()}
    assert sum(len(original.lookup_all(algorithm, value)) > 1 for value, algorithm in keys) > 1000
    for copy in (CorpusLookup.from_bytes(original.to_bytes()), CorpusLookup.merge([original, CorpusLookup.empty()])):
        assert copy.algorithms == original.algorithms
        # matches() lists every (algorithm, label) of a value: algorithm order and label order
        assert all(copy.matches(value) == original.matches(value) for value, _ in keys)


@pytest.mark.parametrize("module, name, expected", METASPLOIT_BLOCK_API)
def test_metasploit_constants_resolve_through_a_corpus(module, name, expected, metasploit_lookup):
    assert f"{module}!{name}" in metasploit_lookup.lookup_all("ror13_additive", expected)


@pytest.fixture(scope="module")
def metasploit_lookup():
    modules = {}
    for module, name, _ in METASPLOIT_BLOCK_API:
        modules.setdefault(module, []).append(name)
    # unrelated names in the same modules must not disturb the lookup
    extra = [(module, [f"Unrelated{index}" for index in range(200)]) for module in modules]
    return CorpusBuilder(list(modules.items()) + extra, [A.get_algorithm("ror13_additive")]).build_lookup()


def test_merge_can_leave_out_algorithms():
    first = CorpusBuilder(MODULES, ["ror13"]).build_lookup()
    second = CorpusBuilder(MODULES, ["djb2", "crc32"]).build_lookup()
    merged = CorpusLookup.merge([first, second, CorpusLookup(("crc32_wide",), [], [])],
                                exclude={"crc32", "crc32_wide", "absent"})
    assert merged.algorithms == ("ror13", "djb2")
    assert merged.lookup("crc32", A.crc32(b"connect")) is None
    assert merged.lookup("djb2", A.djb2(b"connect")) == "ws2_32.dll!connect"
    assert len(merged) == len(first) + len(second) // 2


def test_from_mapping_accepts_short_and_uppercase_keys():
    lookup = CorpusLookup.from_mapping({"x": {"1F": "a.dll!b"}}, {"x": {"1f": ["c.dll!d"]}})
    assert lookup.lookup_all("x", 0x1F) == ["a.dll!b", "c.dll!d"]
    assert CorpusLookup.from_mapping({}, None).algorithms == ()


@pytest.mark.parametrize(
    "mapping, collisions",
    [
        ([], None),
        ({"bad name": {}}, None),
        ({1: {}}, None),
        ({"x": []}, None),
        ({"x": {"zz": "a!b"}}, None),
        ({"x": {"123456789": "a!b"}}, None),
        ({"x": {"": "a!b"}}, None),
        ({"x": {1: "a!b"}}, None),
        ({"x": {"01": ""}}, None),
        ({"x": {"01": "a\nb"}}, None),
        ({"x": {"01": 5}}, None),
        ({"x": {"01": "a" * 5000}}, None),
        ({"x": {}}, {"y": {}}),
        ({"x": {}}, []),
        ({"x": {}}, {"x": []}),
        ({"x": {}}, {"x": {"01": "a!b"}}),
        ({"x": {}}, {"x": {"01": [7]}}),
        # a trailing newline must not slip through the name and key patterns
        ({"ror13\n": {"ec0e4e8e": "k.dll!A"}}, None),
        ({"ror13": {"ec0e4e8e\n": "k.dll!A"}}, None),
        ({"x": {}}, {"x": {"01\n": ["a!b"]}}),
    ],
)
def test_from_mapping_rejects_malformed_tables(mapping, collisions):
    with pytest.raises(CorpusError):
        CorpusLookup.from_mapping(mapping, collisions)  # type: ignore[arg-type]


def test_from_mapping_entry_cap(monkeypatch):
    monkeypatch.setattr(C, "MAX_ENTRIES", 2)
    with pytest.raises(CorpusError, match="entries"):
        CorpusLookup.from_mapping({"x": {"1": "a", "2": "b", "3": "c"}})


def test_from_mapping_label_cap(monkeypatch):
    monkeypatch.setattr(C, "MAX_LABELS", 1)
    with pytest.raises(CorpusError, match="labels"):
        CorpusLookup.from_mapping({"x": {"1": "a", "2": "b"}})


# --------------------------------------------------------------------------- blob loading

@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"not gzip at all",
        gzip.compress(b"[1, 2", mtime=0),
        gzip.compress(b"\xff\xfe", mtime=0),
        gzip.compress(b"[]", mtime=0),
        gzip.compress(b"[" * 100000 + b"]" * 100000, mtime=0),
        gzip.compress(b'{"n": ' + b"9" * 50 + b"}", mtime=0),
        gzip.compress(b'{"n": NaN}', mtime=0),
        _gz({"format": "other", "version": 1}),
        _gz({"format": C.FORMAT_HASHDB}),
        _gz({"format": C.FORMAT_HASHDB, "version": True}),
        _gz({"format": C.FORMAT_HASHDB, "version": 2, "algorithms": {}}),
        _gz({"format": C.FORMAT_HASHDB, "version": 1}),
        _hashdb({"x": {"01": "a!b"}})[:-4],
        _hashdb({"x": {"01": "a!b"}}) + b"trailing",
        _hashdb({"x": {"01": "a!b"}}) + _hashdb({}),
    ],
)
def test_from_bytes_rejects_malformed_blobs(blob):
    with pytest.raises(CorpusError):
        CorpusLookup.from_bytes(blob)


def test_from_bytes_rejects_non_bytes():
    with pytest.raises(CorpusError):
        CorpusLookup.from_bytes("text")  # type: ignore[arg-type]


def test_from_bytes_order_field():
    table = {"b": {"01": "x!y"}, "a": {"02": "x!z"}}
    assert CorpusLookup.from_bytes(_hashdb(table, order=["b", "a"])).algorithms == ("b", "a")
    assert CorpusLookup.from_bytes(_hashdb(table)).algorithms == ("b", "a")  # gzip of unsorted JSON
    for bad in (["a"], ["a", "a", "b"], ["a", "b", "c"], "ab", [1, 2]):
        with pytest.raises(CorpusError, match="order"):
            CorpusLookup.from_bytes(_hashdb(table, order=bad))
    with pytest.raises(CorpusError, match="order"):
        CorpusLookup.from_bytes(_hashdb([], order=["a"]))


def test_decompression_bomb_is_refused():
    bomb = gzip.compress(b"\x00" * (2 * 1024 * 1024), mtime=0)
    assert len(bomb) < 10000
    with pytest.raises(CorpusError, match="exceeds"):
        CorpusLookup.from_bytes(bomb, max_decompressed=1024 * 1024)
    with pytest.raises(CorpusError, match="exceeds"):
        C.gunzip_capped(bomb, 1024)
    assert C.gunzip_capped(bomb, 2 * 1024 * 1024) == b"\x00" * (2 * 1024 * 1024)


def test_compressed_size_cap(monkeypatch):
    monkeypatch.setattr(C, "MAX_COMPRESSED_BYTES", 10)
    with pytest.raises(CorpusError, match="larger"):
        C.gunzip_capped(_hashdb({}))


def test_loads_json_errors_are_corpus_errors():
    assert C.loads_json('{"a": [1, 2.5, "x"]}') == {"a": [1, 2.5, "x"]}
    for bad in ("{", b"\xff", "Infinity", "-" + "1" * 30, 5):
        with pytest.raises(CorpusError):
            C.loads_json(bad)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- export-name files

def test_exports_round_trip_and_determinism():
    blob = C.encode_exports(MODULES)
    decoded = C.decode_exports(blob)
    assert decoded == [
        ("kernel32.dll", ["GetProcAddress", "LoadLibraryA", "VirtualAlloc"]),
        ("kernelbase.dll", ["LoadLibraryA", "VirtualProtect"]),
        ("ws2_32.dll", ["WSAStartup", "connect"]),
    ]
    assert C.encode_exports(list(reversed(MODULES))) == blob
    assert C.encode_exports(decoded) == blob


def test_merge_exports():
    merged = C.merge_exports(
        [("A.dll", ["x", "y"]), ("bad!", ["z"])],
        [("a.dll", ["y", "w", ""]), ("b.dll", [])],
    )
    assert merged == [("a.dll", ["w", "x", "y"])]


@pytest.mark.parametrize(
    "document",
    [
        {"format": C.FORMAT_EXPORTS, "version": 1},
        {"format": C.FORMAT_EXPORTS, "version": 1, "modules": []},
        {"format": C.FORMAT_EXPORTS, "version": 1, "modules": {"Kernel32.dll": []}},
        {"format": C.FORMAT_EXPORTS, "version": 1, "modules": {"a!b": []}},
        {"format": C.FORMAT_EXPORTS, "version": 1, "modules": {"a.dll": "x"}},
        {"format": C.FORMAT_EXPORTS, "version": 1, "modules": {"a.dll": ["ok", ""]}},
        {"format": C.FORMAT_EXPORTS, "version": 1, "modules": {"a.dll": [1]}},
        {"format": C.FORMAT_HASHDB, "version": 1, "modules": {}},
    ],
)
def test_decode_exports_rejects_malformed_documents(document):
    with pytest.raises(CorpusError):
        C.decode_exports(_gz(document))


def test_decode_exports_caps(monkeypatch):
    blob = C.encode_exports([("a.dll", ["x", "y"]), ("b.dll", ["z"])])
    monkeypatch.setattr(C, "MAX_MODULES", 1)
    with pytest.raises(CorpusError, match="modules"):
        C.decode_exports(blob)
    monkeypatch.setattr(C, "MAX_MODULES", 10)
    monkeypatch.setattr(C, "MAX_LABELS", 2)
    with pytest.raises(CorpusError, match="names"):
        C.decode_exports(blob)


def test_label_helpers():
    assert C.split_label("kernel32.dll!LoadLibraryA") == ("kernel32.dll", "LoadLibraryA")
    assert C.split_label("bare") == ("", "bare")
    assert C.normalize_module_name(" A.DLL ") == "a.dll"
    for bad in ("", " ", "a!b", "a/b", "a\\b", "a\tb", "x" * 300, None, 5):
        assert C.normalize_module_name(bad) is None
    assert C.is_valid_export_name("??0Foo@@QAE@XZ")
    for bad in ("", "a\x7f", "a\x01", "x" * 1025, b"bytes", None):
        assert not C.is_valid_export_name(bad)


def test_unencodable_names_are_rejected():
    surrogate = "x" + chr(0xD800)
    assert not C.is_valid_export_name(surrogate)
    assert C.normalize_module_name(surrogate + ".dll") is None
    with pytest.raises(CorpusError):
        CorpusLookup.from_mapping({"x": {"01": surrogate}})
    with pytest.raises(CorpusError):
        C.decode_exports(_gz({"format": C.FORMAT_EXPORTS, "version": 1, "modules": {"a.dll": [surrogate]}}))
    builder = CorpusBuilder([("a.dll", [surrogate, "ok"])], ["djb2_wide"])
    assert builder.labels == ("a.dll!ok",) and builder.skipped == 1
    assert len(builder.build_lookup()) == 1


def test_builder_label_cap(monkeypatch):
    monkeypatch.setattr(C, "MAX_LABELS", 2)
    with pytest.raises(CorpusError):
        CorpusBuilder([("a.dll", ["x", "y", "z"])])


def test_exports_writer_enforces_the_reader_caps(monkeypatch):
    modules = [("a.dll", ["x", "y"]), ("b.dll", ["z"])]
    expected = [("a.dll", ["x", "y"]), ("b.dll", ["z"])]
    text_length = len(gzip.decompress(C.encode_exports(modules)))
    monkeypatch.setattr(C, "MAX_LABELS", 2)
    with pytest.raises(CorpusError, match="export names"):
        C.encode_exports(modules)
    monkeypatch.setattr(C, "MAX_LABELS", 3)
    assert C.decode_exports(C.encode_exports(modules)) == expected
    monkeypatch.setattr(C, "MAX_MODULES", 1)
    with pytest.raises(CorpusError, match="modules"):
        C.encode_exports(modules)
    monkeypatch.setattr(C, "MAX_MODULES", 2)
    assert C.decode_exports(C.encode_exports(modules)) == expected
    monkeypatch.setattr(C, "MAX_DECOMPRESSED_BYTES", text_length - 1)
    with pytest.raises(CorpusError, match="exceed"):
        C.encode_exports(modules)
    monkeypatch.setattr(C, "MAX_DECOMPRESSED_BYTES", text_length)
    blob = C.encode_exports(modules)  # exactly at the cap
    assert C.decode_exports(blob, max_decompressed=C.MAX_DECOMPRESSED_BYTES) == expected
    monkeypatch.setattr(C, "MAX_COMPRESSED_BYTES", len(blob) - 1)
    with pytest.raises(CorpusError, match="compressed"):
        C.encode_exports(modules)


def test_hashdb_writer_enforces_the_reader_caps(monkeypatch):
    lookup = CorpusBuilder(MODULES, ["ror13"]).build_lookup()
    entries, labels = len(lookup), len(set(label for _, _, label in lookup.iter_entries()))
    text_length = len(gzip.decompress(lookup.to_bytes()))
    monkeypatch.setattr(C, "MAX_ENTRIES", entries - 1)
    with pytest.raises(CorpusError, match="entries"):
        lookup.to_bytes()
    monkeypatch.setattr(C, "MAX_ENTRIES", entries)
    monkeypatch.setattr(C, "MAX_LABELS", labels - 1)
    with pytest.raises(CorpusError, match="labels"):
        lookup.to_bytes()
    monkeypatch.setattr(C, "MAX_LABELS", labels)
    assert sorted(CorpusLookup.from_bytes(lookup.to_bytes()).iter_entries()) == sorted(lookup.iter_entries())
    monkeypatch.setattr(C, "MAX_DECOMPRESSED_BYTES", text_length - 1)
    with pytest.raises(CorpusError, match="exceed"):
        lookup.to_bytes()
    monkeypatch.setattr(C, "MAX_DECOMPRESSED_BYTES", text_length)
    blob = lookup.to_bytes()
    restored = CorpusLookup.from_bytes(blob, max_decompressed=C.MAX_DECOMPRESSED_BYTES)
    assert sorted(restored.iter_entries()) == sorted(lookup.iter_entries())


def test_dense_exports_document_is_refused_before_parsing(monkeypatch):
    text = '{"format":"hashforge-exports","version":1,"modules":{' + '"a":[],' * 70000 + '"b":[]}}'
    blob = gzip.compress(text.encode(), mtime=0)
    monkeypatch.setattr(jsonsafe, "json", None)  # any attempt to parse would fail with AttributeError
    with pytest.raises(CorpusError, match="objects and arrays"):
        C.decode_exports(blob)


def test_dense_hash_database_is_refused():
    text = '{"format":"hashforge-hashdb","version":1,"algorithms":{"x":{}},"pad":[' + "[]," * 100000 + "[]]}"
    with pytest.raises(CorpusError, match="objects and arrays"):
        CorpusLookup.from_bytes(gzip.compress(text.encode(), mtime=0))


# --------------------------------------------------------------------------- fuzzing

def _mutate(blob: bytes, rng: random.Random) -> bytes:
    data = bytearray(blob)
    choice = rng.randrange(5)
    if choice == 0 and data:
        for _ in range(rng.randrange(1, 8)):
            position = rng.randrange(len(data))
            data[position] ^= 1 << rng.randrange(8)
    elif choice == 1:
        data = data[: rng.randrange(len(data) + 1)]
    elif choice == 2:
        position = rng.randrange(len(data) + 1)
        data[position:position] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 16)))
    elif choice == 3:
        data = bytearray(rng.randrange(256) for _ in range(rng.randrange(0, 64)))
    else:
        data += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 8)))
    return bytes(data)


def _json_mutations(document: dict, rng: random.Random) -> bytes:
    text = json.dumps(document)
    chars = list(text)
    for _ in range(rng.randrange(1, 5)):
        position = rng.randrange(len(chars))
        chars[position] = rng.choice('{}[]",:0123456789abcdefxyz!\\ ')
    return gzip.compress("".join(chars).encode(), mtime=0)


def test_fuzz_hashdb_loader_only_raises_corpus_error():
    rng = random.Random(0xC0)
    valid = CorpusBuilder(MODULES, ["ror13", "djb2"]).to_bytes()
    document = json.loads(gzip.decompress(valid))
    for iteration in range(2500):
        blob = _mutate(valid, rng) if iteration % 2 else _json_mutations(document, rng)
        try:
            lookup = CorpusLookup.from_bytes(blob)
        except CorpusError:
            continue
        assert isinstance(lookup, CorpusLookup)
        for _, _, label in lookup.iter_entries():
            assert isinstance(label, str)


def test_fuzz_exports_decoder_only_raises_corpus_error():
    rng = random.Random(0xC1)
    valid = C.encode_exports(MODULES)
    document = json.loads(gzip.decompress(valid))
    for iteration in range(2500):
        blob = _mutate(valid, rng) if iteration % 2 else _json_mutations(document, rng)
        try:
            decoded = C.decode_exports(blob)
        except ParseError as exc:
            assert isinstance(exc, CorpusError)
            continue
        for module, names in decoded:
            assert C.normalize_module_name(module) == module
            assert all(C.is_valid_export_name(name) for name in names)


# --------------------------------------------------------------------------- algorithm count and load cost

def _algorithm_names(count: int):
    """``count`` distinct valid algorithm names of one to four characters (base 36)."""
    digits = "abcdefghijklmnopqrstuvwxyz0123456789"
    names = []
    for index in range(count):
        name = ""
        while True:
            name = digits[index % 36] + name
            index //= 36
            if not index:
                break
        names.append(name)
    return names


def test_from_mapping_algorithm_cap(monkeypatch):
    monkeypatch.setattr(C, "MAX_ALGORITHMS", 2)
    assert CorpusLookup.from_mapping({"a": {}, "b": {}}).algorithms == ("a", "b")
    with pytest.raises(CorpusError, match="algorithms"):
        CorpusLookup.from_mapping({"a": {}, "b": {}, "c": {}})
    # a collisions object naming more algorithms than allowed is refused before it is read
    with pytest.raises(CorpusError, match="more than 2 algorithms"):
        CorpusLookup.from_mapping({"a": {}}, {"a": {}, "b": {}, "c": {}})


def test_from_bytes_rejects_too_many_algorithms():
    tables = {name: {} for name in _algorithm_names(C.MAX_ALGORITHMS + 1)}
    assert len(tables) == C.MAX_ALGORITHMS + 1
    with pytest.raises(CorpusError, match="more than"):
        CorpusLookup.from_bytes(_hashdb(tables))
    with pytest.raises(CorpusError, match="more than"):
        CorpusLookup.from_bytes(_hashdb(tables, order=list(tables)))
    del tables[next(iter(tables))]
    assert len(CorpusLookup.from_bytes(_hashdb(tables, order=list(tables))).algorithms) == C.MAX_ALGORITHMS


def test_to_bytes_refuses_too_many_algorithms(monkeypatch):
    lookup = CorpusLookup(("a", "b"), (), ())
    blob = lookup.to_bytes()
    monkeypatch.setattr(C, "MAX_ALGORITHMS", 1)
    with pytest.raises(CorpusError, match="algorithms"):
        lookup.to_bytes()
    monkeypatch.setattr(C, "MAX_ALGORITHMS", 2)
    assert lookup.to_bytes() == blob


def test_collisions_resolve_algorithm_ids_out_of_order():
    lookup = CorpusLookup.from_mapping(
        {"a": {"01": "x!a"}, "b": {"01": "x!b"}},
        {"b": {"01": ["y!b"]}, "a": {"01": ["y!a"]}},
    )
    assert lookup.lookup_all("a", 1) == ["x!a", "y!a"]
    assert lookup.lookup_all("b", 1) == ["x!b", "y!b"]


def test_hashdb_many_algorithms_loads_in_linear_time(monkeypatch):
    # Empty tables add no entries and no labels, so only the number of algorithms bounded this
    # load.  Finding each collisions key with list.index made it quadratic (more than a minute of
    # CPU for this input); a name -> id map takes well under a second.  The generous bound only
    # catches that algorithmic regression.  Even CPU time varies with the runner and coverage tracing,
    # so the clock is compared only when HASHFORGE_PERF=1; the load itself always runs.
    monkeypatch.setattr(C, "MAX_ALGORITHMS", 1 << 20)
    tables = {name: {} for name in _algorithm_names(150_000)}
    blob = _hashdb(tables, tables)
    start = time.process_time()
    lookup = CorpusLookup.from_bytes(blob)
    elapsed = time.process_time() - start
    assert len(lookup.algorithms) == 150_000 and len(lookup) == 0
    if os.environ.get("HASHFORGE_PERF") == "1":
        assert elapsed < 30, elapsed


def test_from_bytes_check_can_abort():
    count = 3 * 65536 + 10
    blob = _hashdb({"x": {f"{value:x}": "a.dll!b" for value in range(count)}})
    calls = []
    assert len(CorpusLookup.from_bytes(blob, check=lambda: calls.append(1))) == count
    assert len(calls) >= 1 + count // 65536  # before parsing and every 65,536 entries

    class Stop(Exception):
        pass

    def stop_on_third_call():
        calls.append(1)
        if len(calls) == 3:
            raise Stop()

    calls.clear()
    result = []
    with pytest.raises(Stop):
        result.append(CorpusLookup.from_bytes(blob, check=stop_on_third_call))
    assert len(calls) == 3 and result == []


def test_merge_entry_budget_and_check(monkeypatch):
    first = CorpusBuilder(MODULES, ["ror13"]).build_lookup()
    second = CorpusBuilder(MODULES, ["djb2", "crc32"]).build_lookup()
    total = len(first) + len(second)
    without_crc = len(first) + len(second) // 2
    expected = list(CorpusLookup.merge([first, second], exclude={"crc32"}).iter_entries())
    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", total)
    assert len(CorpusLookup.merge([first, second])) == total
    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", total - 1)
    with pytest.raises(CorpusError, match="hash entries"):
        CorpusLookup.merge(iter([first, second]))
    # entries of left-out algorithms do not count, and the inputs are read only once
    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", without_crc)
    calls = []
    merged = CorpusLookup.merge(iter([first, second]), exclude={"crc32"}, check=lambda: calls.append(1))
    assert list(merged.iter_entries()) == expected and calls
    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", without_crc - 1)
    with pytest.raises(CorpusError, match="hash entries"):
        CorpusLookup.merge([first, second], exclude={"crc32"})

    class Stop(Exception):
        pass

    def stop():
        raise Stop()

    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", total)
    with pytest.raises(Stop):
        CorpusLookup.merge([first, second], check=stop)


# --------------------------------------------------------------------------- build budget and packed build

def test_build_refuses_more_entries_than_the_budget(monkeypatch):
    hashed = []

    def recording(data: bytes) -> int:
        hashed.append(data)
        return zlib.crc32(data)

    builder = CorpusBuilder(MODULES, [A.make_algorithm("recording", recording), A.get_algorithm("djb2")])
    planned = len(builder.labels) * 2
    progress = []
    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", planned - 1)
    with pytest.raises(CorpusError, match="hash entries"):
        builder.build_lookup(lambda done, total: progress.append(done))
    assert hashed == [] and progress == []  # refused before any name was hashed
    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", planned)
    lookup = builder.build_lookup(lambda done, total: progress.append(done))
    assert len(lookup) == planned and progress == [1, 2] and len(hashed) == len(builder.labels)


def _legacy_build_lookup(builder: CorpusBuilder, algorithms):
    """The lookup the way the builder made it before it packed entries itself.

    Every ``(hash, algorithm_index, label_index)`` triple goes through the public
    constructor, which keeps colliding labels in the order the triples list them.
    """
    labels = list(builder.labels)
    entries = []
    errors = {}
    for algorithm_id, algorithm in enumerate(algorithms):
        hash_name = None if algorithm.uses_module else algorithm.name_hasher()
        for label_id, label in enumerate(labels):
            module, export = C.split_label(label)
            try:
                value = algorithm.hash(export, module) if hash_name is None else hash_name(export)
            except HashForgeError:
                errors[algorithm.name] = errors.get(algorithm.name, 0) + 1
                continue
            entries.append((value, algorithm_id, label_id))
    return CorpusLookup(builder.algorithms, labels, entries), errors


def _assert_same_lookup(fast: CorpusLookup, legacy: CorpusLookup):
    assert fast.algorithms == legacy.algorithms
    assert list(fast.iter_entries()) == list(legacy.iter_entries())  # same order, colliding labels included
    for value, algorithm in {(value, algorithm) for value, algorithm, _ in legacy.iter_entries()}:
        assert fast.lookup_all(algorithm, value) == legacy.lookup_all(algorithm, value)


def test_build_lookup_matches_the_legacy_constructor():
    algorithms = [
        A.get_algorithm("ror13"),
        A.get_algorithm("ror13_additive"),  # depends on the module name
        A.make_algorithm("strict", compile_program("h = h + c;", max_steps=24).hash),  # refuses long names
        A.make_algorithm("same", lambda data: 0x1234),  # every name collides
        A.get_algorithm("djb2"),
        A.get_algorithm("crc32_wide"),
    ]
    builder = CorpusBuilder(MODULES + _forwarded_exports(), algorithms)
    fast = builder.build_lookup()
    legacy, errors = _legacy_build_lookup(builder, algorithms)
    assert builder.hash_errors == errors and errors["strict"] > 0
    _assert_same_lookup(fast, legacy)
    assert fast.lookup_all("ror13", A.ror13(b"LoadLibraryA")) == [
        "kernel32.dll!LoadLibraryA",
        "kernelbase.dll!LoadLibraryA",
    ]
    assert fast.lookup("same", 0x1234) == builder.labels[0]


def _random_algorithm(rng: random.Random, index: int) -> A.Algorithm:
    seed = rng.randrange(1 << 32)
    buckets = rng.choice((1, 2, 3, 7, 1 << 32))  # few buckets force collisions
    refuse = rng.choice((None, 2, 3, 5))  # refuse some names, as a program over its step limit does

    def value(data: bytes) -> int:
        digest = zlib.crc32(data, seed)
        if refuse is not None and digest % refuse == 0:
            raise HashForgeError("refused")
        return (digest ^ seed) % buckets

    if rng.random() < 0.3:
        return A.Algorithm(name=f"mod{index}", description="test", module_func=lambda name, module: value(name + module.encode()))
    return A.make_algorithm(f"name{index}", value)


def test_fuzz_build_lookup_matches_the_legacy_constructor():
    rng = random.Random(0xB17D)
    for _ in range(2000):
        pool = [f"Name{index}" for index in range(rng.randrange(1, 10))]
        modules = [
            (f"m{index}.dll", rng.sample(pool, rng.randrange(len(pool) + 1)))
            for index in range(rng.randrange(1, 4))
        ]
        algorithms = [_random_algorithm(rng, index) for index in range(rng.randrange(1, 4))]
        builder = CorpusBuilder(modules, algorithms)
        fast = builder.build_lookup()
        legacy, errors = _legacy_build_lookup(builder, algorithms)
        assert builder.hash_errors == errors
        _assert_same_lookup(fast, legacy)


def test_packed_construction_checks_the_hash_range():
    assert CorpusLookup._from_sorted_packed(("a",), ["x"], [5 << 64]).lookup("a", 5) == "x"
    assert len(CorpusLookup._from_sorted_packed((), (), [])) == 0
    for bad in ([-1], [(1 << 32) << 64]):
        with pytest.raises(HashForgeError, match="out of range"):
            CorpusLookup._from_sorted_packed(("a",), ["x"], bad)
    with pytest.raises(HashForgeError, match="duplicate"):
        CorpusLookup._from_sorted_packed(("a", "a"), ["x"], [])


@pytest.mark.skipif(os.environ.get("HASHFORGE_PERF") != "1", reason="memory measurement; set HASHFORGE_PERF=1")
def test_build_lookup_peak_memory_per_entry():
    # One tuple per entry cost about 290 bytes at the peak; one packed int about 70.
    modules = [(f"m{index % 50}.dll", [f"Export{index:06d}"]) for index in range(20_000)]
    builder = CorpusBuilder(modules)
    tracemalloc.start()
    try:
        lookup = builder.build_lookup()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(lookup) == 20_000 * len(A.algorithm_names())
    assert peak / len(lookup) < 100, peak / len(lookup)


def test_fuzz_hashdb_algorithm_and_collision_keys(monkeypatch):
    """Inflated, duplicated and unknown algorithm and collision keys only ever raise CorpusError."""
    monkeypatch.setattr(C, "MAX_ALGORITHMS", 6)
    rng = random.Random(0xA16)
    valid_names = ["ror13", "djb2", "x", "y.z"] + [f"n{index}" for index in range(12)]
    invalid_names = ["bad name", "a" * 65, "", "q\n"]

    def pick(valid, invalid):
        return rng.choice(invalid if rng.random() < 0.04 else valid)

    def key() -> str:
        return pick(valid_names, invalid_names)

    def table(collision: bool) -> str:
        if rng.random() < 0.02:
            return rng.choice(["[]", "5", "null"])
        items = []
        for _ in range(rng.randrange(4)):
            hex_key = pick(["01", "ff", "ec0e4e8e", "7"], ["123456789", "zz", ""])
            if collision:
                value = pick([["a.dll!b"], ["c!d", "e!f"], []], ["a!b", [5]])
            else:
                value = pick(["a.dll!b", "c!d"], ["", 5, ["x"]])
            items.append(f"{json.dumps(hex_key)}:{json.dumps(value)}")
        return "{" + ",".join(items) + "}"

    def members(count: int, collision: bool) -> str:
        # written by hand so that one key can appear more than once
        return "{" + ",".join(f"{json.dumps(key())}:{table(collision)}" for _ in range(count)) + "}"

    accepted = 0
    reasons = []
    for _ in range(2500):
        parts = ['"format":"hashforge-hashdb"', '"version":1', f'"algorithms":{members(rng.randrange(10), False)}']
        if rng.random() < 0.6:
            parts.append(f'"collisions":{members(rng.randrange(10), True)}')
        if rng.random() < 0.2:
            parts.append('"order":' + json.dumps([key() for _ in range(rng.randrange(10))]))
        blob = gzip.compress(("{" + ",".join(parts) + "}").encode(), mtime=0)
        try:
            lookup = CorpusLookup.from_bytes(blob)
        except CorpusError as exc:
            reasons.append(str(exc))
            continue
        accepted += 1
        assert len(lookup.algorithms) <= 6 and len(set(lookup.algorithms)) == len(lookup.algorithms)
        for value, algorithm, label in lookup.iter_entries():
            assert label in lookup.lookup_all(algorithm, value)
    # every path is exercised: accepted documents, the algorithm cap and unknown collision keys
    assert accepted >= 100, accepted
    assert sum("more than 6 algorithms" in reason for reason in reasons) >= 100
    assert sum("collisions for unknown algorithm" in reason for reason in reasons) >= 100


def test_build_lookup_polls_check_inside_one_algorithm():
    names = [f"Name{index}" for index in range(5000)]
    calls = []
    lookup = CorpusBuilder([("big.dll", names)], ["djb2"]).build_lookup(check=lambda: calls.append(1))
    assert len(lookup) == 5000 and len(calls) >= 4

    class Stop(Exception):
        pass

    def stop():
        raise Stop()

    progress = []
    with pytest.raises(Stop):  # aborted inside the first algorithm, before it finished
        CorpusBuilder([("big.dll", names)], ["djb2"], check=stop).build_lookup(lambda *a: progress.append(a))
    assert progress == []


def test_sort_packed_matches_a_plain_sort_and_polls():
    rng = random.Random(7)
    items = [(rng.getrandbits(32) << 64) | (rng.randrange(3) << 32) | rng.randrange(50) for _ in range(150_000)]
    items += items[:1000]  # duplicates
    calls = []
    ordered = C._sort_packed(items, unique=False, check=lambda: calls.append(1))
    assert ordered == sorted(dict.fromkeys(items), key=lambda item: item >> 32)
    assert len(calls) >= 4
    unique = list(dict.fromkeys(items))
    assert C._sort_packed(unique, unique=True) == sorted(unique)
    for bad in (-1, (1 << 32) << 64):
        with pytest.raises(HashForgeError):
            C._sort_packed([bad], unique=True)


def test_merge_does_not_build_a_tuple_per_entry():
    count = 50_000

    def make(seed):
        labels = [f"m{seed}.dll!Name{index}" for index in range(count)]
        entries = [((index * 2654435761 + seed) & 0xFFFFFFFF, index % 2, index) for index in range(count)]
        return CorpusLookup(["a", "b"], labels, entries)

    first, second = make(1), make(2)
    tracemalloc.start()
    try:
        merged = CorpusLookup.merge([first, second, first])
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(merged) == 2 * count
    assert peak / len(merged) < 250  # about 165 bytes per entry; a tuple per entry took about 360
    assert merged.lookup("a", 1) == "m1.dll!Name0" and merged.lookup("a", 2) == "m2.dll!Name0"


def test_repeated_collision_labels_cost_no_memory():
    collisions = {"a": {"00000001": ["x.dll!A"] * 200_000}}
    tracemalloc.start()
    try:
        lookup = CorpusLookup.from_mapping({"a": {"00000001": "x.dll!A"}}, collisions)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(lookup) == 1 and lookup.lookup_all("a", 1) == ["x.dll!A"]
    assert peak < 4 * 1024 * 1024  # a tuple per repeated label took about 23 MiB


def test_export_refuses_an_oversized_database_before_serialising(monkeypatch):
    lookup = CorpusBuilder([("kernel32.dll", [f"Function{index}" for index in range(200)])], ["ror13", "djb2"]).build_lookup()
    text = json.dumps(lookup.to_mapping()[0], separators=(",", ":"))
    assert lookup._minimum_json_size() <= len(text)
    monkeypatch.setattr(C, "MAX_DECOMPRESSED_BYTES", 1000)

    def no_dumps(*args, **kwargs):
        raise AssertionError("serialised although the size bound already exceeds the limit")

    monkeypatch.setattr(C.json, "dumps", no_dumps)
    with pytest.raises(CorpusError, match="enable fewer algorithms"):
        lookup.to_bytes()


def test_error_messages_shorten_untrusted_text():
    huge = "k" * 1_000_000
    with pytest.raises(CorpusError) as info:
        CorpusLookup.from_mapping({"a": {huge: "x.dll!A"}})
    assert len(str(info.value)) < 200 and "1000000 characters" in str(info.value)
    with pytest.raises(CorpusError) as info:
        C.decode_exports(_gz({"format": "hashforge-exports", "version": 1, "modules": {"M" * 100_000: []}}))
    assert len(str(info.value)) < 200
    with pytest.raises(CorpusError) as info:
        CorpusLookup.from_mapping({"a" * 70_000: {}})
    assert len(str(info.value)) < 200


def test_remove_modules():
    kept, removed = C.remove_modules(MODULES, [" KERNEL32.DLL ", "missing.dll", 5, "bad!name"])
    assert removed == ["kernel32.dll"]
    assert [module for module, _ in kept] == ["kernelbase.dll", "ws2_32.dll"]
    assert dict(kept)["ws2_32.dll"] == ["WSAStartup", "connect"]
    assert C.remove_modules(MODULES, []) == (C.merge_exports(MODULES), [])
    assert C.remove_modules([], ["kernel32.dll"]) == ([], [])

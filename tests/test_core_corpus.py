from __future__ import annotations

import gzip
import json
import random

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

from __future__ import annotations

import json
import os
import struct
import threading

import binaryninja as bn
import pytest

from _pe_builder import build_pe
from hashforge import bn_adapter as adapter
from hashforge.core import algorithms as A
from hashforge.core import corpus as C
from hashforge.core.annotate import MARKER
from hashforge.core.corpus import CorpusBuilder, CorpusLookup, decode_exports, encode_exports
from hashforge.core.state import ResolvedState
from hashforge.core.resolver import Match

T = bn.InstructionTextTokenType
LLA = 0x0726774C
GPA = 0x7802F749
SMALL_CORPUS = [("kernel32.dll", ["LoadLibraryA", "GetProcAddress", "VirtualAlloc"]), ("ws2_32.dll", ["connect"])]


def _set(key, value):
    assert bn.Settings().contains(key), key
    bn.Settings.values[key] = value


def _write_user_corpus(plugin, modules):
    path = plugin.user_corpus_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(encode_exports(modules))
    return path


@pytest.fixture
def env(plugin_env):
    """Plugin with a tiny user corpus and two algorithms (fast)."""
    _set("hashforge.algorithms", ["ror13", "ror13_additive"])
    _write_user_corpus(plugin_env, SMALL_CORPUS)
    return plugin_env


def _push(value):
    return [bn.InstructionTextToken(T.InstructionToken, "push"), bn.InstructionTextToken(T.IntegerToken, hex(value), value, 4, 0)]


def _view(session_id=11):
    bv = bn.BinaryView(b"\x00" * 0x40, start=0x401000, filename="sample.exe", session_id=session_id)
    func = bv.add_function(0x401000, "resolver", [(_push(LLA), 0x401000), (_push(GPA), 0x401005)])
    return bv, func


def _messages(level):
    return [text for lvl, text, _ in bn.LOG if lvl == level]


def _read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


# --------------------------------------------------------------------------- settings / config

def test_settings_are_registered_and_valid(plugin_env):
    assert bn.Settings.groups == {"hashforge": "HashForge"}
    assert set(bn.Settings.schema) == {key for key, _ in plugin_env.SETTINGS}
    assert bn.Settings.rejected == []
    assert bn.Settings().get_string_list("hashforge.algorithms") == list(A.algorithm_names())
    for _, properties in plugin_env.SETTINGS:
        assert properties["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]


def test_read_config_defaults_without_registered_settings():
    from hashforge import plugin

    config = plugin.read_config()
    assert config == plugin.Config(builtin=tuple(A.algorithm_names()))
    assert [algorithm.name for algorithm in config.algorithms] == list(A.algorithm_names())
    assert config.warnings == ()


def test_read_config_validates_values(plugin_env):
    _set("hashforge.algorithms", ["djb2", " crc32 ", "nope"])
    _set("hashforge.customAlgorithms", ["mine: h = h + c;", "broken"])
    _set("hashforge.xorKey", "zz")
    _set("hashforge.minValue", -5)
    _set("hashforge.minTableRun", 1)
    _set("hashforge.extraDatabases", [" a.json.gz ", "", 5])
    _set("hashforge.inlineRendering", False)
    config = plugin_env.read_config()
    assert config.builtin == ("djb2", "crc32")
    assert [algorithm.name for algorithm in config.custom] == ["mine"]
    assert [algorithm.name for algorithm in config.algorithms] == ["djb2", "crc32", "mine"]
    assert (config.xor_key, config.min_value, config.min_table_run) == (0, 0, 2)
    assert config.extra_databases == ("a.json.gz",)
    assert config.inline is False
    joined = " | ".join(config.warnings)
    assert "unknown algorithms ignored: nope" in joined
    assert "custom algorithm rejected: entry 2" in joined
    assert "XOR key ignored" in joined
    _set("hashforge.xorKey", "0x10")
    _set("hashforge.minValue", 1 << 40)
    config = plugin_env.read_config()
    assert config.xor_key == 0x10 and config.min_value == 0xFFFFFFFF


# --------------------------------------------------------------------------- corpus manager

def test_corpus_manager_caches_until_inputs_change(env):
    config = env.read_config()
    first, warnings = env.CORPUS.lookup(config)
    assert warnings == []
    assert first.lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"
    assert env.CORPUS.lookup(config)[0] is first
    _write_user_corpus(env, SMALL_CORPUS + [("ntdll.dll", ["RtlExitUserThread", "NtClose"])])
    second = env.CORPUS.lookup(config)[0]
    assert second is not first and second.lookup("ror13_additive", 0x6F721347) == "ntdll.dll!RtlExitUserThread"
    env.CORPUS.invalidate()
    assert env.CORPUS.lookup(config)[0] is not second


def test_corpus_manager_reports_bad_inputs(env, tmp_path):
    with open(env.user_corpus_path(), "wb") as handle:
        handle.write(b"garbage")
    good_db = tmp_path / "good.json.gz"
    good_db.write_bytes(CorpusLookup.from_mapping({"custom_db": {"11223344": "x.dll!Magic"}}).to_bytes())
    _set("hashforge.extraDatabases", [str(good_db), str(tmp_path / "missing.json.gz")])
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert any(w.startswith("user corpus ignored") for w in warnings)
    assert any("missing.json.gz ignored" in w for w in warnings)
    assert lookup.lookup("custom_db", 0x11223344) == "x.dll!Magic"
    assert "custom_db" in lookup.algorithms


def test_extra_databases_do_not_bring_back_disabled_algorithms(env, tmp_path):
    every_builtin = tmp_path / "all.json.gz"  # as exported with the default settings
    every_builtin.write_bytes(CorpusBuilder(SMALL_CORPUS).to_bytes())
    custom = tmp_path / "custom.json.gz"
    custom.write_bytes(CorpusLookup.from_mapping({"custom_db": {"11223344": "x.dll!Magic"}}).to_bytes())
    _set("hashforge.extraDatabases", [str(every_builtin), str(custom)])
    _set("hashforge.algorithms", ["ror13_additive"])
    crc = A.crc32("LoadLibraryA")
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == []
    assert lookup.algorithms == ("ror13_additive", "custom_db")
    assert lookup.lookup("crc32", crc) is None
    assert lookup.lookup("custom_db", 0x11223344) == "x.dll!Magic"
    bv = bn.BinaryView(b"\x00" * 16, start=0x401000, session_id=15)
    func = bv.add_function(0x401000, "f", [(_push(LLA), 0x401000), (_push(crc), 0x401005)])
    task = env.cmd_resolve_all(bv)
    assert task.outcome.comments == 1 and func.get_comment_at(0x401005) == ""
    _set("hashforge.algorithms", [])  # an empty list enables every built-in algorithm again
    lookup = env.CORPUS.lookup(env.read_config())[0]
    assert lookup.lookup("crc32", crc) == "kernel32.dll!LoadLibraryA"


def test_corpus_holds_only_names_the_user_added(env):
    # HashForge ships no export names: without a user corpus or hash database the lookup is empty.
    assert not [key for key, _ in env.SETTINGS if "bundled" in key.lower()]
    os.remove(env.user_corpus_path())
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == [] and len(lookup) == 0
    _write_user_corpus(env, [("ntdll.dll", ["RtlExitUserThread"])])
    lookup = env.CORPUS.lookup(env.read_config())[0]
    assert lookup.lookup("ror13_additive", 0x6F721347) == "ntdll.dll!RtlExitUserThread"
    assert lookup.lookup("ror13_additive", LLA) is None


def test_corpus_manager_reports_names_a_custom_algorithm_rejects(env):
    # 29 steps per byte: the 400-character name exceeds the 10000-step limit
    _write_user_corpus(env, SMALL_CORPUS + [("long.dll", ["L" * 400])])
    _set("hashforge.customAlgorithms", ["tiny: h = h" + " + c" * 14 + ";"])
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == ["tiny: 1 name(s) could not be hashed"]
    assert lookup.lookup("tiny", 14 * sum(b"connect")) == "ws2_32.dll!connect"


def test_empty_corpus_is_reported_and_changes_nothing(env, tmp_path):
    bn.UI_ENABLED = True
    os.remove(env.user_corpus_path())
    bv, func = _view()
    task = env.cmd_resolve_all(bv)
    assert task.error is None and task.outcome is None
    assert func.comments == {} and bv.metadata == {} and bv.reports == []
    assert _messages("error") == [env.EMPTY_CORPUS_MESSAGE]
    assert bn.MESSAGES[-1][1] == env.EMPTY_CORPUS_MESSAGE
    assert "Import exports from DLL folder" in env.EMPTY_CORPUS_MESSAGE
    data = bytearray(0x40)
    struct.pack_into("<3I", data, 0, *(A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "connect")))
    table_bv = bn.BinaryView(bytes(data), start=0x500000, session_id=18)
    assert env.cmd_scan_tables(table_bv).outcome is None
    assert table_bv.comments == {} and table_bv.metadata == {}
    target = tmp_path / "db.json.gz"
    bn.queue_response("save_filename", str(target))
    assert env.cmd_export_database(None).outcome == 0
    assert not target.exists()
    assert _messages("error").count(env.EMPTY_CORPUS_MESSAGE) == 3
    bn.queue_response("text_line", b"LoadLibraryA=0xEC0E4E8E")  # identification needs no corpus
    assert any(result.algorithm == "ror13" for result in env.cmd_identify(bv).outcome)


def test_user_corpus_path_without_user_directory(env):
    bn.USER_DIRECTORY = None
    assert env.user_corpus_path() is None
    assert env.load_user_corpus(None) == []
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == [] and len(lookup) == 0


def test_configuration_warnings_are_logged_by_commands(env, tmp_path):
    _set("hashforge.algorithms", ["ror13", "ror13_additive", "not_an_algorithm"])
    bv, _ = _view()
    env.cmd_resolve_all(bv)
    assert any("unknown algorithms ignored: not_an_algorithm" in m for m in _messages("warn"))
    bn.LOG.clear()
    bn.queue_response("save_filename", str(tmp_path / "db.json.gz"))
    env.cmd_export_database(bv)
    assert any("unknown algorithms ignored: not_an_algorithm" in m for m in _messages("warn"))


def test_task_check_without_message(plugin_env):
    seen = []

    def work(task):
        task.check()
        seen.append(task.progress)
        task.cancel()
        task.check()
        seen.append("not reached")

    task = plugin_env.HashForgeTask("check", work)
    task.start()
    assert seen == ["HashForge: check"] and task.error is None


def test_setting_registration_failure_is_logged(plugin_env, monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin_env._register_settings()
    assert sum("could not register setting" in m for m in _messages("warn")) == len(plugin_env.SETTINGS)


# --------------------------------------------------------------------------- commands

def test_cmd_resolve_all(env):
    bn.UI_ENABLED = True
    bv, func = _view()
    task = env.cmd_resolve_all(bv)
    assert task.error is None and task.finished
    assert task.outcome.comments == 2
    assert func.get_comment_at(0x401000).startswith(f"{MARKER} 0x0726774c = kernel32.dll!LoadLibraryA")
    assert bv.reports and bv.reports[0][0] == "HashForge: resolved constants"
    assert "| 0x401005 | resolver | 0x7802f749 |" in bv.reports[0][1]
    assert any("resolved 2 constant(s) in 1 function(s), 2 comment(s) written" in m for m in _messages("info"))
    assert task.progress_history[-1] == "HashForge: resolving constants (1/1 functions)"
    assert adapter.INLINE.lookup(("session", 11), LLA) == "kernel32!LoadLibraryA"


def test_cmd_resolve_function_headless_has_no_report(env):
    bv, func = _view()
    other = bv.add_function(0x402000, "other", [(_push(LLA), 0x402000)])
    env.cmd_resolve_function(bv, func)
    assert func.get_comment_at(0x401005)
    assert other.get_comment_at(0x402000) == ""
    assert bv.reports == []


def test_cmd_resolve_respects_settings(env):
    _set("hashforge.addComments", False)
    _set("hashforge.xorKey", "0x01010101")
    bv = bn.BinaryView(b"\x00", start=0x401000, session_id=12)
    func = bv.add_function(0x401000, "f", [(_push(LLA ^ 0x01010101), 0x401000)])
    task = env.cmd_resolve_all(bv)
    assert len(task.outcome.resolved) == 1 and task.outcome.comments == 0
    assert func.comments == {}


def test_cmd_resolve_cancelled_while_hashing(env):
    bn.BackgroundTaskThread.auto_cancel_after = 1
    bv, func = _view()
    task = env.cmd_resolve_all(bv)
    assert task.error is None and task.outcome is None
    assert func.comments == {}
    assert "resolve API hashes: cancelled" in _messages("info")


def test_cmd_scan_tables(env):
    bn.UI_ENABLED = True
    data = bytearray(0x80)
    struct.pack_into("<3I", data, 0x20, *(A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "connect")))
    bv = bn.BinaryView(bytes(data), start=0x500000, session_id=13)
    task = env.cmd_scan_tables(bv)
    assert task.error is None and len(task.outcome.tables) == 1
    assert bv.get_comment_at(0x500028).startswith(f"{MARKER} 0x")
    assert bv.reports[0][0] == "HashForge: hash tables"
    assert any("found 1 hash table(s) with 3 entries" in m for m in _messages("info"))
    _set("hashforge.minTableRun", 4)
    assert env.cmd_scan_tables(bv).outcome.tables == []


def test_cmd_identify(env):
    bn.UI_ENABLED = True
    bv, _ = _view()
    bn.queue_response("text_line", b"LoadLibraryA=0xEC0E4E8E")
    task = env.cmd_identify(bv)
    assert isinstance(task, env.HashForgeTask) and task.error is None and task.can_cancel
    results = task.outcome
    assert any(result.algorithm == "ror13" and result.method == "plain" for result in results)
    assert bv.reports[-1][0] == "HashForge: algorithm identification"
    bn.queue_response("text_line", "LoadLibraryA=0x1, GetProcAddress=0x2")
    assert env.cmd_identify(bv).outcome == []
    assert "no algorithm explains the samples" in _messages("info")
    bn.queue_response("text_line", b"not a sample")
    assert env.cmd_identify(bv) is None
    assert bn.MESSAGES and "Cannot parse samples" in bn.MESSAGES[-1][1]
    assert env.cmd_identify(bv) is None  # dialog cancelled
    bn.queue_response("text_line", b"   ")
    assert env.cmd_identify(bv) is None


def test_cmd_add_exports(env):
    bv = bn.BinaryView(b"", filename="C:\\lab\\Helper.DLL", session_id=14)
    for name in ("HelperInit", "HelperRun"):
        bv.add_symbol(bn.CoreSymbol(bn.SymbolType.FunctionSymbol, 0x1000, name))
    task = env.cmd_add_exports(bv)
    assert task.outcome == 2
    modules = dict(decode_exports(_read_bytes(env.user_corpus_path())))
    assert modules["helper.dll"] == ["HelperInit", "HelperRun"]
    assert "kernel32.dll" in modules
    assert env.cmd_add_exports(bv).outcome == 0  # nothing new
    lookup = env.CORPUS.lookup(env.read_config())[0]
    assert lookup.lookup("ror13", A.ror13("HelperRun")) == "helper.dll!HelperRun"


def test_cmd_add_exports_failures(env):
    empty = bn.BinaryView(b"", filename="nothing.dll")
    assert env.cmd_add_exports(empty).outcome == 0
    assert any("has no exported symbols" in m for m in _messages("warn"))
    bv = bn.BinaryView(b"", filename="lib.dll")
    bv.add_symbol(bn.CoreSymbol(bn.SymbolType.FunctionSymbol, 0x1000, "Exported"))
    bn.USER_DIRECTORY = None
    assert env.cmd_add_exports(bv).outcome == 0
    assert any("no user directory" in m for m in _messages("error"))


def test_cmd_add_exports_keeps_the_corpus_when_it_would_exceed_the_reader_caps(env, monkeypatch):
    before = _read_bytes(env.user_corpus_path())
    monkeypatch.setattr(C, "MAX_LABELS", sum(len(names) for _, names in SMALL_CORPUS))  # full already
    bv = bn.BinaryView(b"", filename="lib.dll")
    bv.add_symbol(bn.CoreSymbol(bn.SymbolType.FunctionSymbol, 0x1000, "Exported"))
    assert env.cmd_add_exports(bv).outcome == 0
    assert _read_bytes(env.user_corpus_path()) == before
    assert any("Could not update the user corpus" in m and "export names" in m for m in _messages("error"))
    # the corpus that was kept is still usable
    lookup = env.CORPUS.lookup(env.read_config())[0]
    assert lookup.lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"


def test_cmd_export_database_reports_a_database_it_cannot_write(env, tmp_path, monkeypatch):
    target = tmp_path / "db.json.gz"
    monkeypatch.setattr(C, "MAX_ENTRIES", 3)
    bn.queue_response("save_filename", str(target))
    task = env.cmd_export_database(None)
    assert task.error is None and task.outcome == 0
    assert not target.exists()
    assert any("Could not write the hash database: more than 3 entries" in m for m in _messages("error"))


def test_concurrent_corpus_updates_keep_every_module(env):
    errors = []

    def add(module):
        try:
            env._merge_into_user_corpus([(module, [f"{module.split('.')[0]}Export{i}" for i in range(50)])])
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=add, args=(f"mod{i}.dll",)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert errors == []
    modules = dict(decode_exports(_read_bytes(env.user_corpus_path())))
    assert {f"mod{i}.dll" for i in range(8)} <= set(modules)
    assert "kernel32.dll" in modules


def test_corpus_build_does_not_hold_the_cache_lock(env, monkeypatch):
    entered = threading.Event()
    release = threading.Event()

    class SlowBuilder(CorpusBuilder):
        def build_lookup(self, on_progress=None):
            entered.set()
            assert release.wait(30)
            return super().build_lookup(on_progress)

    monkeypatch.setattr(env, "CorpusBuilder", SlowBuilder)
    config = env.read_config()
    results = []
    builder = threading.Thread(target=lambda: results.append(env.CORPUS.lookup(config)))
    builder.start()
    try:
        assert entered.wait(30)
        invalidator = threading.Thread(target=env.CORPUS.invalidate)
        invalidator.start()
        invalidator.join(5)
        assert not invalidator.is_alive()
    finally:
        release.set()
        builder.join(30)
    assert results and results[0][0].lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"


def test_cmd_add_exports_refuses_to_overwrite_a_corrupt_corpus(env):
    with open(env.user_corpus_path(), "wb") as handle:
        handle.write(b"corrupt")
    bv = bn.BinaryView(b"", filename="lib.dll")
    bv.add_symbol(bn.CoreSymbol(bn.SymbolType.FunctionSymbol, 0x1000, "Exported"))
    assert env.cmd_add_exports(bv).outcome == 0
    assert _read_bytes(env.user_corpus_path()) == b"corrupt"
    assert any("Could not update the user corpus" in m for m in _messages("error"))


def test_cmd_import_folder(env, tmp_path):
    folder = tmp_path / "dlls"
    folder.mkdir()
    (folder / "first.dll").write_bytes(build_pe([b"FirstAlpha", b"FirstBeta"]).bytes())
    (folder / "Second.DLL").write_bytes(build_pe([b"SecondOnly"], pe32_plus=False).bytes())
    (folder / "resources.dll").write_bytes(build_pe(with_exports=False).bytes())
    (folder / "broken.dll").write_bytes(b"MZ" + b"\x00" * 10)
    (folder / "readme.txt").write_text("not a dll")
    bn.queue_response("directory", str(folder))
    task = env.cmd_import_folder(None)
    assert task.outcome == 3
    modules = dict(decode_exports(_read_bytes(env.user_corpus_path())))
    assert modules["first.dll"] == ["FirstAlpha", "FirstBeta"] and modules["second.dll"] == ["SecondOnly"]
    assert any("skipped broken.dll" in m for m in _messages("debug"))
    assert any("from 2 module(s)" in m and "(1 file(s) skipped)" in m for m in _messages("info"))
    assert task.progress_history[-1] == "HashForge: reading export tables (4/4)"
    assert env.cmd_import_folder(None) is None  # dialog cancelled


def test_cmd_import_folder_warns_when_files_are_left_out(env, tmp_path, monkeypatch):
    folder = tmp_path / "dlls"
    folder.mkdir()
    for name in ("a.dll", "b.dll", "c.dll"):
        (folder / name).write_bytes(build_pe([name[0].upper().encode() + b"Export"]).bytes())
    monkeypatch.setattr(env, "MAX_DIRECTORY_FILES", 2)
    bn.queue_response("directory", str(folder))
    assert env.cmd_import_folder(None).outcome == 2
    modules = dict(decode_exports(_read_bytes(env.user_corpus_path())))
    assert "b.dll" in modules and "c.dll" not in modules
    assert any("more than 2 PE files; only the first 2" in m for m in _messages("warn"))


def test_cmd_import_folder_without_exports(env, tmp_path):
    bn.queue_response("directory", str(tmp_path))
    assert env.cmd_import_folder(None).outcome == 0
    assert any("no export names found in 0 file(s)" in m for m in _messages("warn"))


def test_cmd_import_folder_storage_failure(env, tmp_path):
    folder = tmp_path / "dlls"
    folder.mkdir()
    (folder / "first.dll").write_bytes(build_pe([b"FirstAlpha"]).bytes())
    bn.USER_DIRECTORY = None
    bn.queue_response("directory", str(folder))
    assert env.cmd_import_folder(None).outcome == 0
    assert any("Could not update the user corpus" in m for m in _messages("error"))


def test_cmd_export_database(env, tmp_path):
    target = tmp_path / "out" / "db.json.gz"
    bn.queue_response("save_filename", str(target))
    task = env.cmd_export_database(None)
    assert task.error is None
    lookup = CorpusLookup.from_bytes(target.read_bytes())
    assert lookup.algorithms == ("ror13", "ror13_additive")
    assert lookup.lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"
    assert task.outcome == len(lookup) == 8
    assert env.cmd_export_database(None) is None


def test_exported_database_can_replace_the_corpus(env, tmp_path):
    target = tmp_path / "db.json.gz"
    bn.queue_response("save_filename", str(target))
    env.cmd_export_database(None)
    os.remove(env.user_corpus_path())
    _set("hashforge.extraDatabases", [str(target)])
    env.CORPUS.invalidate()
    bv, func = _view()
    task = env.cmd_resolve_all(bv)
    assert task.outcome.comments == 2


def test_cmd_clear(env):
    bv, func = _view()
    env.cmd_resolve_all(bv)
    task = env.cmd_clear(bv)
    assert isinstance(task, env.HashForgeTask) and task.can_cancel and task.error is None
    assert task.outcome == 2
    assert func.comments == {}
    assert "removed HashForge lines from 2 comment(s)" in _messages("info")
    assert task.progress_history[-1] == "HashForge: clearing annotations (2/2)"


def test_cmd_clear_cancelled_keeps_the_state_for_a_rerun(env):
    bv, func = _view()
    env.cmd_resolve_all(bv)
    original = func.get_comment_at

    def cancelling_get_comment_at(address):
        bn.BackgroundTaskThread.started[-1].cancel()  # the user cancels while the first record is cleared
        return original(address)

    func.get_comment_at = cancelling_get_comment_at
    task = env.cmd_clear(bv)
    assert task.outcome == 1
    assert adapter.STATE_KEY in bv.metadata
    assert any("cancelled; run the command again to finish" in m for m in _messages("info"))
    func.get_comment_at = original
    assert env.cmd_clear(bv).outcome == 1
    assert func.comments == {} and adapter.STATE_KEY not in bv.metadata


def test_unreadable_stored_state_is_reported_and_kept(env):
    bn.UI_ENABLED = True
    bv, func = _view()
    stored = json.dumps({"format": "hashforge-state", "version": 2})
    bv.store_metadata(adapter.STATE_KEY, stored)
    task = env.cmd_resolve_all(bv)
    assert task.error is None and task.outcome is None
    assert bv.metadata[adapter.STATE_KEY] == stored and func.comments == {}
    assert any("cannot be read (unsupported state version); nothing was changed" in m for m in _messages("error"))
    assert "Clear HashForge annotations" in bn.MESSAGES[-1][1]
    data = bytearray(0x40)
    struct.pack_into("<3I", data, 0, *(A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "connect")))
    table_bv = bn.BinaryView(bytes(data), start=0x500000, session_id=16)
    table_bv.store_metadata(adapter.STATE_KEY, "{not json")
    assert env.cmd_scan_tables(table_bv).outcome is None
    assert table_bv.comments == {} and table_bv.metadata[adapter.STATE_KEY] == "{not json"
    # Clear is the explicit reset
    assert env.cmd_clear(table_bv).outcome == 0 and adapter.STATE_KEY not in table_bv.metadata
    assert len(env.cmd_scan_tables(table_bv).outcome.tables) == 1


def test_resolve_summary_counts_skipped_functions(env):
    class Unreadable(bn.Function):
        @property
        def instructions(self):
            raise RecursionError("too deep")

    bv, func = _view()
    bv._functions.append(Unreadable(bv, 0x402000, "nested"))
    task = env.cmd_resolve_all(bv)
    assert task.outcome.skipped == 1 and task.outcome.comments == 2
    assert any("2 comment(s) written, 1 function(s) skipped" in m for m in _messages("info"))


def test_cmd_scan_tables_reports_progress(env):
    data = bytearray(0x80)
    struct.pack_into("<3I", data, 0x20, *(A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "connect")))
    bv = bn.BinaryView(bytes(data), start=0x500000, session_id=17)
    task = env.cmd_scan_tables(bv)
    assert "HashForge: scanning for hash tables" in task.progress_history
    assert task.progress_history[-1] == "HashForge: scanning for hash tables (100%)"


# --------------------------------------------------------------------------- helpers

def test_task_failures_are_logged(plugin_env):
    def work(task):
        raise ValueError("boom")

    task = plugin_env.HashForgeTask("explode", work)
    task.start()
    assert "ValueError: boom" in task.error
    assert any(m.startswith("explode failed:") for m in _messages("error"))
    assert task.can_cancel


def test_safe_wrapper_and_validators(plugin_env):
    bn.UI_ENABLED = True

    def crash(bv):
        raise RuntimeError("bad")

    assert plugin_env._safe(crash)(None) is None
    assert any("crash failed" in m for m in _messages("error"))
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.ErrorIcon
    assert plugin_env._valid_view(object()) and not plugin_env._valid_view(None)
    assert plugin_env._valid_function(object(), object()) and not plugin_env._valid_function(object(), None)


def test_on_view_ready_restores_inline_labels(plugin_env, monkeypatch):
    bv = bn.BinaryView(b"", session_id=21)
    state = ResolvedState()
    state.record(LLA, [Match("ror13_additive", "kernel32.dll!LoadLibraryA")])
    bv.store_metadata(adapter.STATE_KEY, state.to_json())
    plugin_env._on_view_ready(bv)
    assert adapter.INLINE.lookup(("session", 21), LLA) == "kernel32!LoadLibraryA"
    plugin_env._on_view_ready(object())  # no metadata API: logged, not raised
    assert any("could not read stored state" in m for m in _messages("warn"))

    def failing(view, enabled=True):
        raise RuntimeError("view closed")

    monkeypatch.setattr(adapter, "restore_inline", failing)
    plugin_env._on_view_ready(bv)
    assert any("could not restore inline labels: view closed" in m for m in _messages("warn"))


def test_register_is_idempotent(plugin_env):
    assert plugin_env.register() is True
    commands = list(bn.PluginCommand.registered)
    assert [command.name for command in commands] == [entry[1] for entry in plugin_env.COMMANDS]
    assert {command.kind for command in commands} == {"view", "function"}
    assert len(bn.ConstantRenderer._registered_renderers) == 1
    assert len(bn.BinaryViewType.initial_analysis_callbacks) == 1
    assert plugin_env.register() is False
    assert len(bn.PluginCommand.registered) == len(commands)
    assert len(bn.ConstantRenderer._registered_renderers) == 1


def test_register_survives_renderer_failure(plugin_env, monkeypatch):
    def failing():
        raise RuntimeError("renderer API changed")

    monkeypatch.setattr(adapter, "register_renderer", failing)
    assert plugin_env.register() is True
    assert any("inline rendering unavailable" in m for m in _messages("warn"))


def test_registered_actions_run_through_the_menu_wrappers(env):
    env.register()
    by_name = {command.name: command for command in bn.PluginCommand.registered}
    bv, func = _view()
    resolve = by_name["HashForge\\Resolve API hashes in all functions"]
    assert resolve.is_valid(bv)
    resolve.action(bv)
    assert func.get_comment_at(0x401000)
    by_name["HashForge\\Clear HashForge annotations"].action(bv)
    assert func.comments == {}
    per_function = by_name["HashForge\\Resolve API hashes in current function"]
    assert per_function.kind == "function" and per_function.is_valid(bv, func)
    per_function.action(bv, func)
    assert func.get_comment_at(0x401005)


# --------------------------------------------------------------------------- corpus build budget and cancellation

def _extra_database(tmp_path, mapping):
    path = tmp_path / "extra.json.gz"
    path.write_bytes(CorpusLookup.from_mapping(mapping).to_bytes())
    return path


def test_user_corpus_over_the_build_budget_is_reported_not_raised(env, tmp_path, monkeypatch):
    extra = _extra_database(tmp_path, {"ror13_additive": {f"{LLA:08x}": "kernel32.dll!LoadLibraryA"}})
    _set("hashforge.extraDatabases", [str(extra)])
    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", 1)  # the user corpus needs 4 names x 2 algorithms
    bv, func = _view()
    task = env.cmd_resolve_all(bv)
    assert task.error is None and task.outcome.comments == 1
    assert func.get_comment_at(0x401000).startswith(f"{MARKER} 0x0726774c = kernel32.dll!LoadLibraryA")
    assert func.get_comment_at(0x401005) == ""  # GetProcAddress is only in the user corpus
    assert any(
        m.startswith("user corpus not hashed: 4 export names x 2 algorithms = 8 hash entries, more than 1")
        for m in _messages("warn")
    )
    assert _messages("error") == []


def test_extra_databases_over_the_merge_budget_are_reported(env, tmp_path, monkeypatch):
    _set("hashforge.extraDatabases", [str(_extra_database(tmp_path, {"custom_db": {"11223344": "x.dll!Magic"}}))])
    monkeypatch.setattr(C, "MAX_BUILD_ENTRIES", 8)  # the user corpus alone fills the budget
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == ["hash databases ignored: the merged lookup would hold 9 hash entries, more than 8"]
    assert lookup.lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"
    assert lookup.lookup("custom_db", 0x11223344) is None


@pytest.mark.parametrize("cancel_at", [3, 4, 5])
def test_cancel_while_loading_hash_databases_caches_nothing(env, tmp_path, cancel_at):
    # progress lines: two hashed algorithms, then one per check: before the file is read, before
    # it is parsed and at its first entry
    _set("hashforge.extraDatabases", [str(_extra_database(tmp_path, {"custom_db": {"11223344": "x.dll!Magic"}}))])
    bn.BackgroundTaskThread.auto_cancel_after = cancel_at
    bv, func = _view()
    task = env.cmd_resolve_all(bv)
    assert task.error is None and task.outcome is None and func.comments == {}
    assert task.progress_history[-1] == "HashForge: loading hash databases"
    assert len(task.progress_history) == cancel_at
    assert "resolve API hashes: cancelled" in _messages("info")
    assert env.CORPUS._lookup is None  # the cancelled build was not cached
    bn.BackgroundTaskThread.auto_cancel_after = None
    lookup, warnings = env.CORPUS.lookup(env.read_config())  # the next lookup builds again
    assert warnings == [] and lookup.lookup("custom_db", 0x11223344) == "x.dll!Magic"
    assert env.CORPUS._lookup is lookup


def test_concurrent_corpus_misses_build_once(env, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    waiting = threading.Event()
    builds = []

    class CountingSlowBuilder(CorpusBuilder):
        def build_lookup(self, on_progress=None):
            builds.append(self)
            entered.set()
            assert release.wait(30)
            return super().build_lookup(on_progress)

    monkeypatch.setattr(env, "CorpusBuilder", CountingSlowBuilder)
    config = env.read_config()
    results = {}
    first = threading.Thread(target=lambda: results.__setitem__("first", env.CORPUS.lookup(config)))
    second = threading.Thread(
        target=lambda: results.__setitem__("second", env.CORPUS.lookup(config, check=waiting.set))
    )
    first.start()
    try:
        assert entered.wait(30)
        second.start()
        assert waiting.wait(30)  # the second caller polls its check while it waits for the running build
    finally:
        release.set()
        first.join(30)
        if second.ident is not None:
            second.join(30)
    assert len(builds) == 1
    assert results["first"][0] is results["second"][0]
    assert results["second"][1] == []
    assert results["first"][0].lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"


def test_waiting_for_another_build_can_be_cancelled(env):
    class Stop(Exception):
        pass

    def stop():
        raise Stop()

    config = env.read_config()
    assert env.CORPUS._build_lock.acquire(timeout=5)  # as if another command were building
    try:
        with pytest.raises(Stop):
            env.CORPUS.lookup(config, check=stop)
    finally:
        env.CORPUS._build_lock.release()
    # no other build and no database to load: the check is never called
    lookup, _ = env.CORPUS.lookup(config, check=stop)
    assert lookup.lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"


def test_import_folder_stops_reading_once_the_corpus_limits_are_reached(env, tmp_path, monkeypatch):
    folder = tmp_path / "dlls"
    folder.mkdir()
    for name in ("a.dll", "b.dll", "c.dll"):
        stem = name[0].upper().encode()
        (folder / name).write_bytes(build_pe([stem + b"One", stem + b"Two", stem + b"Two"]).bytes())
    monkeypatch.setattr(env, "MAX_LABELS", 3)
    bn.queue_response("directory", str(folder))
    task = env.cmd_import_folder(None)
    assert any("stopped after 2 of 3 file(s)" in m for m in _messages("warn"))
    assert "HashForge: reading export tables (3/3)" not in task.progress_history


def test_inline_setting_takes_effect_on_the_next_command(env):
    bv, _ = _view(session_id=91)
    env.adapter.INLINE.enabled = True
    _set("hashforge.inlineRendering", False)
    env.cmd_clear(bv)
    assert env.adapter.INLINE.enabled is False
    _set("hashforge.inlineRendering", True)
    env._on_view_ready(bv)
    assert env.adapter.INLINE.enabled is True


def test_corpus_build_polls_cancellation_inside_one_algorithm(env, monkeypatch):
    _write_user_corpus(env, [("big.dll", [f"Name{index}" for index in range(3000)])])
    _set("hashforge.algorithms", ["djb2"])
    bn.BackgroundTaskThread.auto_cancel_after = 2
    bv, func = _view()
    task = env.cmd_resolve_all(bv)
    assert task.outcome is None and func.comments == {}
    assert task.progress_history == ["HashForge: hashing export names (0/1 algorithms)"] * 2
    assert env.CORPUS._lookup is None


def test_cmd_scan_tables_says_at_least_when_a_limit_stopped_the_scan(env, monkeypatch):
    bn.UI_ENABLED = True
    monkeypatch.setattr(adapter, "MAX_SCAN_ENTRIES", 3)
    data = bytearray(0x80)
    table = [A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "connect")]
    struct.pack_into("<3I", data, 0x20, *table)
    struct.pack_into("<3I", data, 0x40, *table)
    bv = bn.BinaryView(bytes(data), start=0x500000, session_id=14)
    task = env.cmd_scan_tables(bv)
    assert len(task.outcome.tables) == 1 and task.outcome.truncated
    assert "at least 1 table(s) found" in bv.reports[0][1]
    assert any("found at least 1 hash table(s) with 3 entries" in m for m in _messages("info"))


def test_cmd_import_folder_reports_unreadable_export_names(env, tmp_path):
    folder = tmp_path / "dlls"
    folder.mkdir()
    (folder / "first.dll").write_bytes(build_pe([b"Good", b"\xffbad", b"has space"]).bytes())
    (folder / "second.dll").write_bytes(build_pe([b"Other", b"\xfe"]).bytes())
    bn.queue_response("directory", str(folder))
    assert env.cmd_import_folder(None).outcome == 2
    assert any("3 export name(s) could not be read" in m for m in _messages("warn"))
    assert any("(0 file(s) skipped, 3 export name(s) could not be read)" in m for m in _messages("info"))



# --------------------------------------------------------------------------- reviewed additions

def test_scan_unaligned_setting(env):
    assert env.read_config().scan_unaligned is False
    data = bytearray(0x80)
    struct.pack_into("<3I", data, 0x21, *(A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "connect")))
    bv = bn.BinaryView(bytes(data), start=0x500000, session_id=41)
    assert env.cmd_scan_tables(bv).outcome.tables == []
    _set("hashforge.scanUnaligned", True)
    assert env.read_config().scan_unaligned is True
    task = env.cmd_scan_tables(bv)
    assert [(start + hit.offset, hit.count) for start, hit in task.outcome.tables] == [(0x500021, 3)]
    assert bv.get_comment_at(0x500025).startswith(f"{MARKER} 0x")


def test_resolve_logs_and_reports_constants_per_algorithm(env):
    bn.UI_ENABLED = True
    bv, _ = _view()
    env.cmd_resolve_all(bv)
    assert "constants per algorithm: ror13_additive 2" in _messages("info")
    assert "| ror13_additive | 2 |" in bv.reports[0][1]


def test_cmd_lookup_value_lists_every_match(env):
    bn.UI_ENABLED = True
    modules = [(f"mod{i}.dll", ["LoadLibraryA"]) for i in range(10)]
    _write_user_corpus(env, SMALL_CORPUS + modules)
    bv, _ = _view()
    bn.queue_response("text_line", b"0xEC0E4E8E")
    task = env.cmd_lookup_value(bv)
    assert task.error is None and task.can_cancel
    labels = [label for _, label in task.outcome]
    assert len(labels) == 11 and "kernel32.dll!LoadLibraryA" in labels and "mod9.dll!LoadLibraryA" in labels
    assert all(algorithm == "ror13" for algorithm, _ in task.outcome)  # more than the resolver's cap of 8
    assert bv.reports[-1][0] == "HashForge: hash lookup" and "11 match(es)." in bv.reports[-1][1]
    assert any(m.startswith("0xec0e4e8e: 11 match(es): ") for m in _messages("info"))


def test_cmd_lookup_value_applies_the_settings(env):
    bv, _ = _view()
    _set("hashforge.xorKey", "0x01010101")
    bn.queue_response("text_line", str(LLA ^ 0x01010101))
    assert env.cmd_lookup_value(bv).outcome == [("ror13_additive", "kernel32.dll!LoadLibraryA")]
    _set("hashforge.xorKey", "")
    _set("hashforge.algorithms", ["ror13"])  # ror13_additive disabled
    bn.queue_response("text_line", hex(LLA))
    assert env.cmd_lookup_value(bv).outcome == []
    assert f"0x{LLA:08x} is not a known hash" in _messages("info")
    bn.queue_response("text_line", "0xFFFFFFFF")  # an ignored sentinel value
    assert env.cmd_lookup_value(bv).outcome == []


def test_cmd_lookup_value_input_handling(env):
    bv, _ = _view()
    assert env.cmd_lookup_value(bv) is None  # dialog cancelled
    bn.queue_response("text_line", b"  ")
    assert env.cmd_lookup_value(bv) is None
    bn.queue_response("text_line", b"0x1g")
    assert env.cmd_lookup_value(bv) is None
    assert any("Cannot parse the constant" in m for m in _messages("error"))
    os.remove(env.user_corpus_path())
    bn.queue_response("text_line", b"0x10000")
    assert env.cmd_lookup_value(bv).outcome is None
    assert env.EMPTY_CORPUS_MESSAGE in _messages("error")


def test_cmd_corpus_summary(env):
    bn.UI_ENABLED = True
    bv, _ = _view()
    task = env.cmd_corpus_summary(bv)
    assert task.error is None and task.outcome == decode_exports(_read_bytes(env.user_corpus_path()))
    title, report = bv.reports[-1][:2]
    assert title == "HashForge: user corpus"
    assert "2 module(s), 4 export name(s)." in report and "| kernel32.dll | 3 |" in report
    assert any(m.endswith(": 2 module(s), 4 export name(s)") for m in _messages("info"))
    with open(env.user_corpus_path(), "wb") as handle:
        handle.write(b"corrupt")
    assert env.cmd_corpus_summary(bv).outcome is None
    assert any("Could not read the user corpus" in m for m in _messages("error"))
    os.remove(env.user_corpus_path())
    assert env.cmd_corpus_summary(bv).outcome == []
    bn.USER_DIRECTORY = None
    assert env.cmd_corpus_summary(bv).outcome == []
    assert any("(no user directory)" in m for m in _messages("info"))


def test_cmd_remove_module(env):
    config = env.read_config()
    before = env.CORPUS.lookup(config)[0]
    assert before.lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"
    bn.queue_response("text_line", b" KERNEL32.DLL ")
    task = env.cmd_remove_module(None)
    assert task.error is None and task.outcome == 3
    assert decode_exports(_read_bytes(env.user_corpus_path())) == [("ws2_32.dll", ["connect"])]
    assert any("removed kernel32.dll (3 export name(s))" in m for m in _messages("info"))
    lookup = env.CORPUS.lookup(config)[0]
    assert lookup is not before and lookup.lookup("ror13_additive", LLA) is None
    stored = _read_bytes(env.user_corpus_path())
    bn.queue_response("text_line", "kernel32.dll")
    assert env.cmd_remove_module(None).outcome == 0
    assert "kernel32.dll is not in the user corpus" in _messages("warn")
    assert _read_bytes(env.user_corpus_path()) == stored


def test_cmd_remove_module_input_and_failures(env):
    assert env.cmd_remove_module(None) is None  # dialog cancelled
    bn.queue_response("text_line", b"   ")
    assert env.cmd_remove_module(None) is None
    bn.queue_response("text_line", b"bad/name.dll")
    assert env.cmd_remove_module(None) is None
    assert any("Invalid module name" in m for m in _messages("error"))
    with open(env.user_corpus_path(), "wb") as handle:
        handle.write(b"corrupt")
    bn.queue_response("text_line", b"kernel32.dll")
    assert env.cmd_remove_module(None).outcome == 0
    assert _read_bytes(env.user_corpus_path()) == b"corrupt"
    assert any("Could not update the user corpus" in m for m in _messages("error"))
    bn.USER_DIRECTORY = None
    bn.queue_response("text_line", b"kernel32.dll")
    assert env.cmd_remove_module(None).outcome == 0
    assert any("there is no user corpus" in m for m in _messages("error"))


def test_cmd_clear_corpus_needs_confirmation(env):
    before = _read_bytes(env.user_corpus_path())
    assert env.cmd_clear_corpus(None) is None  # not confirmed (the dialog returned OK, not Yes)
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    assert env.cmd_clear_corpus(None) is None
    assert _read_bytes(env.user_corpus_path()) == before
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    task = env.cmd_clear_corpus(None)
    assert task.error is None and task.outcome == 4
    assert decode_exports(_read_bytes(env.user_corpus_path())) == []
    assert any("cleared the user corpus" in m and "(4 export name(s) removed)" in m for m in _messages("info"))
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == [] and len(lookup) == 0
    # the corpus commands still work on the cleared corpus
    bv = bn.BinaryView(b"", filename="lib.dll")
    bv.add_symbol(bn.CoreSymbol(bn.SymbolType.FunctionSymbol, 0x1000, "Exported"))
    assert env.cmd_add_exports(bv).outcome == 1


def test_cmd_clear_corpus_failures(env):
    os.remove(env.user_corpus_path())
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    assert env.cmd_clear_corpus(None).outcome == 0  # nothing to clear; no file is created
    assert not os.path.exists(env.user_corpus_path())
    with open(env.user_corpus_path(), "wb") as handle:
        handle.write(b"corrupt")
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    assert env.cmd_clear_corpus(None).outcome == 0
    assert _read_bytes(env.user_corpus_path()) == b"corrupt"
    assert any("Could not clear the user corpus" in m for m in _messages("error"))


def test_cmd_identify_reports_a_custom_algorithm_entry(env):
    bn.UI_ENABLED = True
    bv, _ = _view()
    bn.queue_response("text_line", f"LoadLibraryA=0x{A.ror_n('LoadLibraryA', 7):08x}, connect=0x{A.ror_n('connect', 7):08x}")
    results = env.cmd_identify(bv).outcome
    assert any(result.algorithm == "ror7_add" for result in results)
    assert "- `ror7_add: h = ror(h, 7) + c;`" in bv.reports[-1][1]
    bn.queue_response("text_line", "kernel32.dll!LoadLibraryA=0x0726774C")
    assert [result.algorithm for result in env.cmd_identify(bv).outcome] == ["ror13_additive"]


def test_cmd_lookup_value_reports_matches_filtered_by_the_policy(env):
    bn.UI_ENABLED = True
    bv, _ = _view()
    _set("hashforge.minValue", 0x10000000)  # LLA (0x0726774c) is below it
    bn.queue_response("text_line", hex(LLA))
    assert env.cmd_lookup_value(bv).outcome == []  # nothing resolves under the policy
    report = bv.reports[-1][1]
    assert "1 match(es)." in report and "| kernel32.dll!LoadLibraryA | ror13_additive |" in report
    assert f"Filtered: 0x{LLA:08x} is below the minimum value 0x10000000" in report
    assert f"0x{LLA:08x} is not a known hash" not in _messages("info")
    assert any(m.startswith(f"0x{LLA:08x}: 1 match(es) filtered out (") for m in _messages("info"))
    _set("hashforge.minValue", 0)
    _set("hashforge.xorKey", hex(0xFFFFFFFF ^ LLA))  # the sentinel 0xffffffff looks up LLA
    bn.queue_response("text_line", "0xFFFFFFFF")
    assert env.cmd_lookup_value(bv).outcome == []
    assert "Filtered: 0xffffffff is an ignored sentinel value" in bv.reports[-1][1]

from __future__ import annotations

import os
import struct

import binaryninja as bn
import pytest

from _pe_builder import build_pe
from hashforge import bn_adapter as adapter
from hashforge.core import algorithms as A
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
    """Plugin with a tiny user corpus, no bundled corpus and two algorithms (fast)."""
    _set("hashforge.useBundledCorpus", False)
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


def test_corpus_manager_uses_bundled_corpus(env):
    _set("hashforge.useBundledCorpus", True)
    _set("hashforge.algorithms", ["ror13_additive"])
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == []
    assert lookup.lookup("ror13_additive", 0x006B8029) == "ws2_32.dll!WSAStartup"
    assert lookup.lookup("ror13_additive", 0x6F721347) == "ntdll.dll!RtlExitUserThread"


def test_corpus_manager_reports_names_a_custom_algorithm_rejects(env):
    # 29 steps per byte: the 400-character name exceeds the 10000-step limit
    _write_user_corpus(env, SMALL_CORPUS + [("long.dll", ["L" * 400])])
    _set("hashforge.customAlgorithms", ["tiny: h = h" + " + c" * 14 + ";"])
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == ["tiny: 1 name(s) could not be hashed"]
    assert lookup.lookup("tiny", 14 * sum(b"connect")) == "ws2_32.dll!connect"


def test_bundled_corpus_unavailable_is_a_warning(env, monkeypatch):
    def broken():
        raise OSError("missing data file")

    monkeypatch.setattr(env, "load_bundled_exports", broken)
    _set("hashforge.useBundledCorpus", True)
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == ["bundled corpus unavailable: missing data file"]
    assert lookup.lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"


def test_user_corpus_path_without_user_directory(env):
    bn.USER_DIRECTORY = None
    assert env.user_corpus_path() is None
    assert env.load_user_corpus(None) == []
    _set("hashforge.useBundledCorpus", True)
    _set("hashforge.algorithms", ["ror13_additive"])
    lookup, warnings = env.CORPUS.lookup(env.read_config())
    assert warnings == [] and lookup.lookup("ror13_additive", LLA) == "kernel32.dll!LoadLibraryA"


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
    results = env.cmd_identify(bv)
    assert any(result.algorithm == "ror13" and result.method == "plain" for result in results)
    assert bv.reports[-1][0] == "HashForge: algorithm identification"
    bn.queue_response("text_line", "LoadLibraryA=0x1, GetProcAddress=0x2")
    assert env.cmd_identify(bv) == []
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
    assert env.cmd_clear(bv) == 2
    assert func.comments == {}
    assert "removed HashForge lines from 2 comment(s)" in _messages("info")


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

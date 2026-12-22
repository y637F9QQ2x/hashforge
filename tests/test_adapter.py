from __future__ import annotations

import json
import struct
import threading

import binaryninja as bn
import pytest

from hashforge import bn_adapter as adapter
from hashforge.core import algorithms as A
from hashforge.core import scanner
from hashforge.core import state as S
from hashforge.core.annotate import MARKER, comment_line
from hashforge.core.corpus import CorpusBuilder
from hashforge.core.resolver import Match, Resolver
from hashforge.core.state import ResolvedState

T = bn.InstructionTextTokenType
LOOKUP = CorpusBuilder(
    [
        ("kernel32.dll", ["LoadLibraryA", "GetProcAddress", "VirtualAlloc", "ExitProcess"]),
        ("ws2_32.dll", ["connect", "WSAStartup"]),
    ],
    ["ror13", "ror13_additive"],
).build_lookup()
LLA = 0x0726774C          # ror13_additive kernel32.dll!LoadLibraryA
GPA = 0x7802F749          # ror13_additive kernel32.dll!GetProcAddress
ROR_VA = A.ror13("VirtualAlloc")


@pytest.fixture(autouse=True)
def _clean_registry():
    adapter.INLINE.clear()
    adapter.INLINE.enabled = True
    adapter._RENDERER.clear()
    yield
    adapter.INLINE.clear()
    adapter._RENDERER.clear()


def token(kind, text, value=0, operand=0xFFFFFFFF):
    return bn.InstructionTextToken(kind, text, value, 4, operand)


def push(value):
    return [token(T.InstructionToken, "push"), token(T.TextToken, "    "), token(T.IntegerToken, hex(value), value, 0)]


def mov_reg(value, kind=T.IntegerToken):
    return [
        token(T.InstructionToken, "mov"),
        token(T.RegisterToken, "ecx", 0, 0),
        token(T.OperandSeparatorToken, ", "),
        token(kind, hex(value & 0xFFFFFFFFFFFFFFFF), value, 1),
    ]


def make_view(session_id=1, filename="C:\\samples\\dropper.exe"):
    return bn.BinaryView(b"\x90" * 0x100, start=0x401000, filename=filename, session_id=session_id)


def resolver(**kwargs):
    return Resolver(LOOKUP, **kwargs)


# --------------------------------------------------------------------------- conversions

def test_view_key_and_module_name():
    bv = make_view(session_id=42, filename="/tmp/x/KERNEL32.DLL")
    assert adapter.view_key(bv) == ("session", 42)
    assert adapter.module_name(bv) == "kernel32.dll"
    assert adapter.module_name(make_view(filename="C:\\Windows\\System32\\WS2_32.dll")) == "ws2_32.dll"
    bndb = bn.BinaryView(b"", filename="C:\\db\\case.bndb", original_filename="C:\\in\\ntdll.dll")
    assert adapter.module_name(bndb) == "ntdll.dll"

    class Broken:
        file = None

    assert adapter.view_key(Broken())[0] == "file"


def test_disassembly_constants():
    bv = make_view()
    func = bv.add_function(
        0x401000,
        "sub_401000",
        [
            (push(LLA), 0x401000),
            (mov_reg(-0x13F1B172), 0x401005),
            (mov_reg(0xFFFFFFFFEC0E4E8E, T.PossibleAddressToken), 0x40100A),
            (mov_reg(1 << 40), 0x401014),
            ([token(T.RegisterToken, "eax", 5)], 0x40101E),
        ],
    )
    refs = list(adapter.iter_disassembly_constants(func))
    assert [(ref.address, ref.value, ref.operand, ref.source) for ref in refs] == [
        (0x401000, LLA, 0, "disassembly"),
        (0x401005, 0xEC0E4E8E, 1, "disassembly"),
        (0x40100A, 0xEC0E4E8E, 1, "disassembly"),
    ]
    assert refs[0].function_start == 0x401000 and refs[0].function_name == "sub_401000"


def test_il_constants():
    bv = make_view()
    tree = bn.MediumLevelILInstruction(
        0x401020,
        (
            bn.MediumLevelILConst(GPA, 0x401020),
            [bn.MediumLevelILConstPtr(0x00402000, 0x401020), bn.MediumLevelILFloatConst(1.5, 0x401020)],
            bn.MediumLevelILInstruction(0x401020, (bn.MediumLevelILConst(-1, 0x401020),)),
            bn.MediumLevelILConstPtr(0x140001000, 0x401020),  # 64-bit pointer: not a 32-bit hash
        ),
    )
    func = bv.add_function(0x401000, "f", [], mlil=bn.MediumLevelILFunction([tree]))
    refs = list(adapter.iter_il_constants(func))
    assert [(ref.address, ref.value, ref.source) for ref in refs] == [
        (0x401020, GPA, "il"),
        (0x401020, 0x00402000, "il"),
        (0x401020, 0xFFFFFFFF, "il"),
    ]
    assert list(adapter.iter_il_constants(bv.add_function(0x402000, "g"))) == []
    assert list(adapter.iter_il_constants(bv.add_function(0x403000, "h", mlil=RuntimeError("no IL")))) == []


def test_collect_constants_adds_il_only_values():
    bv = make_view()
    mlil = bn.MediumLevelILFunction(
        [bn.MediumLevelILInstruction(0x401010, (bn.MediumLevelILConst(LLA, 0x401010), bn.MediumLevelILConst(GPA, 0x401010)))]
    )
    func = bv.add_function(0x401000, "f", [(push(LLA), 0x401000)], mlil=mlil)
    refs = adapter.collect_constants(func)
    assert [(ref.address, ref.value) for ref in refs] == [(0x401000, LLA), (0x401010, GPA)]
    assert [(ref.address, ref.value) for ref in adapter.collect_constants(func, use_il=False)] == [(0x401000, LLA)]


# --------------------------------------------------------------------------- state

def test_state_round_trip_and_corruption_handling():
    bv = make_view()
    assert adapter.load_state(bv) == ResolvedState()
    state = ResolvedState()
    state.record(LLA, [Match("ror13_additive", "kernel32.dll!LoadLibraryA")])
    adapter.save_state(bv, state)
    assert adapter.load_state(bv) == state
    adapter.save_state(bv, ResolvedState())
    assert adapter.STATE_KEY not in bv.metadata
    bv.store_metadata(adapter.STATE_KEY, 123)
    assert adapter.load_state(bv) == ResolvedState()
    bv.store_metadata(adapter.STATE_KEY, "{not json")
    assert adapter.load_state(bv) == ResolvedState()
    assert any(level == "warn" and "corrupt" in text for level, text, _ in bn.LOG)
    assert all(logger == adapter.LOGGER_NAME for _, _, logger in bn.LOG)


def test_restore_inline_from_stored_state():
    bv = make_view(session_id=9)
    assert adapter.restore_inline(bv) == 0
    state = ResolvedState()
    state.record(LLA, [Match("ror13_additive", "kernel32.dll!LoadLibraryA")])
    adapter.save_state(bv, state)
    assert adapter.restore_inline(bv, enabled=False) == 1
    assert adapter.INLINE.lookup(("session", 9), LLA) == "kernel32!LoadLibraryA"
    assert adapter.INLINE.enabled is False


# --------------------------------------------------------------------------- resolution

def _resolvable_view():
    bv = make_view(session_id=3)
    func = bv.add_function(
        0x401000,
        "resolve_apis",
        [(push(LLA), 0x401000), (push(GPA), 0x401005), (push(0x1234), 0x40100A), (mov_reg(ROR_VA), 0x40100F)],
    )
    other = bv.add_function(0x402000, "nothing_here", [(push(0x55AA55AA), 0x402000)])
    func.set_comment_at(0x401000, "analyst: decrypts config")
    return bv, func, other


def test_resolve_functions_annotates_and_persists():
    bv, func, other = _resolvable_view()
    progress = []
    result = adapter.resolve_functions(bv, [func, other], resolver(), progress=lambda d, t: progress.append((d, t)))
    assert result.functions == 2 and result.comments == 3 and not result.cancelled
    assert [item.ref.value for item in result.resolved] == [LLA, GPA, ROR_VA]
    assert func.get_comment_at(0x401000) == (
        "analyst: decrypts config\n" + comment_line(LLA, [Match("ror13_additive", "kernel32.dll!LoadLibraryA")])
    )
    assert func.get_comment_at(0x40100F).startswith(f"{MARKER} 0x{ROR_VA:08x} = kernel32.dll!VirtualAlloc (ror13)")
    assert other.comments == {}
    assert bv.transactions == 1
    assert progress[0] == (0, 2) and progress[-1] == (2, 2)
    state = adapter.load_state(bv)
    assert set(state.values) == {LLA, GPA, ROR_VA}
    assert state.comments == {(0x401000, 0x401000), (0x401005, 0x401000), (0x40100F, 0x401000)}
    assert adapter.INLINE.lookup(("session", 3), GPA) == "kernel32!GetProcAddress"
    # running again is idempotent
    adapter.resolve_functions(bv, [func], resolver())
    assert func.get_comment_at(0x401000).count(MARKER) == 1


def test_resolve_without_comments_and_with_xor_key():
    bv, func, _ = _resolvable_view()
    result = adapter.resolve_functions(bv, [func], resolver(), adapter.ResolveOptions(add_comments=False, inline=False))
    assert result.comments == 0 and len(result.resolved) == 3
    assert func.get_comment_at(0x401005) == ""
    assert adapter.INLINE.enabled is False
    keyed = make_view(session_id=4)
    keyed_func = keyed.add_function(0x401000, "f", [(push(LLA ^ 0xA5A5A5A5), 0x401000)])
    result = adapter.resolve_functions(keyed, [keyed_func], resolver(xor_key=0xA5A5A5A5))
    assert result.resolved[0].matches[0].label == "kernel32.dll!LoadLibraryA"
    assert keyed_func.get_comment_at(0x401000).endswith("[xor 0xa5a5a5a5]")


def test_resolve_functions_cancellation_and_misses():
    bv, func, other = _resolvable_view()
    result = adapter.resolve_functions(bv, [func, other], resolver(), should_cancel=lambda: True)
    assert result.cancelled and result.functions == 0 and adapter.STATE_KEY not in bv.metadata
    calls = iter([False, True])
    result = adapter.resolve_functions(bv, [func, other], resolver(), should_cancel=lambda: next(calls))
    assert result.cancelled and result.functions == 1 and result.comments == 3
    empty = make_view()
    nothing = empty.add_function(0x401000, "f", [(push(0x1234), 0x401000)])
    assert adapter.resolve_functions(empty, [nothing], resolver()).resolved == []
    assert empty.transactions == 0 and adapter.STATE_KEY not in empty.metadata


# --------------------------------------------------------------------------- inline renderer

def test_renderer_renders_only_resolved_values_of_the_same_view():
    bv, func, _ = _resolvable_view()
    adapter.resolve_functions(bv, [func], resolver())
    renderer = adapter.HashConstantRenderer()
    hlil = bn.HighLevelILFunction(func)
    instr = bn.HighLevelILInstruction(hlil, 0x401000)
    int32 = bn.IntegerType(4)

    assert renderer.is_valid_for_type(hlil, int32)
    assert renderer.is_valid_for_type(hlil, bn.IntegerType(8))
    for other_type in (bn.EnumerationType(4), bn.PointerType(4), bn.CharType(), bn.IntegerType(2), bn.BoolType()):
        assert not renderer.is_valid_for_type(hlil, other_type)

    tokens = bn.HighLevelILTokenEmitter()
    assert renderer.render_constant(instr, int32, LLA, tokens, None, 0)
    assert [(t.type, t.text) for t in tokens.tokens] == [
        (T.IntegerToken, hex(LLA)),
        (T.CommentToken, " /* kernel32!LoadLibraryA */"),
    ]
    signed = bn.HighLevelILTokenEmitter()
    assert renderer.render_constant(instr, int32, ROR_VA - (1 << 32), signed, None, 0)
    assert signed.tokens[1].text == " /* kernel32!VirtualAlloc */"

    assert not renderer.render_constant(instr, int32, 0x1234, bn.HighLevelILTokenEmitter(), None, 0)
    assert not renderer.render_constant(instr, int32, 1 << 40, bn.HighLevelILTokenEmitter(), None, 0)

    # the same value in another view that never resolved it is left alone
    other_view = make_view(session_id=99)
    other_func = other_view.add_function(0x401000, "f")
    other_instr = bn.HighLevelILInstruction(bn.HighLevelILFunction(other_func), 0x401000)
    assert not renderer.render_constant(other_instr, int32, LLA, bn.HighLevelILTokenEmitter(), None, 0)

    # broken arguments never raise
    assert not renderer.render_constant(object(), int32, LLA, bn.HighLevelILTokenEmitter(), None, 0)
    assert not renderer.is_valid_for_type(hlil, None)


def test_renderer_never_recurses_into_itself():
    bv, func, _ = _resolvable_view()
    adapter.resolve_functions(bv, [func], resolver())
    renderer = adapter.HashConstantRenderer()
    instr = bn.HighLevelILInstruction(bn.HighLevelILFunction(func), 0x401000)
    inner_results = []

    class ReentrantEmitter(bn.HighLevelILTokenEmitter):
        def append_integer_text_token(self, instr_, value, size):
            nested = bn.HighLevelILTokenEmitter()
            inner_results.append(renderer.render_constant(instr_, bn.IntegerType(4), value, nested, None, 0))
            super().append_integer_text_token(instr_, value, size)

    tokens = ReentrantEmitter()
    assert renderer.render_constant(instr, bn.IntegerType(4), LLA, tokens, None, 0)
    assert inner_results == [False] and len(tokens.tokens) == 2

    class FailingEmitter(bn.HighLevelILTokenEmitter):
        def append_integer_text_token(self, instr_, value, size):
            raise RuntimeError("core error")

    assert not renderer.render_constant(instr, bn.IntegerType(4), LLA, FailingEmitter(), None, 0)
    # the guard is released after both the normal and the failing path
    assert renderer.render_constant(instr, bn.IntegerType(4), LLA, bn.HighLevelILTokenEmitter(), None, 0)


def _hlil_of_session(session_id):
    view = make_view(session_id=session_id)
    return bn.HighLevelILFunction(view.add_function(0x401000, "f"))


def test_renderer_disabled_or_empty():
    renderer = adapter.HashConstantRenderer()
    resolved_view = _hlil_of_session(1)
    assert not renderer.is_valid_for_type(None, bn.IntegerType(4))  # nothing resolved yet
    assert not renderer.is_valid_for_type(resolved_view, bn.IntegerType(4))
    adapter.INLINE.set_view(("session", 1), {LLA: "kernel32!LoadLibraryA"})
    assert renderer.is_valid_for_type(resolved_view, bn.IntegerType(4))
    adapter.INLINE.enabled = False
    assert not renderer.is_valid_for_type(resolved_view, bn.IntegerType(4))

    class Exploding(bn.IntegerType):
        @property
        def width(self):
            raise RuntimeError("ffi failure")

    adapter.INLINE.enabled = True
    assert not renderer.is_valid_for_type(resolved_view, Exploding())
    assert not renderer.is_valid_for_type(None, bn.IntegerType(4))  # no function: never raises


def test_renderer_ignores_views_without_labels():
    renderer = adapter.HashConstantRenderer()
    adapter.INLINE.set_view(("session", 1), {LLA: "kernel32!LoadLibraryA"})
    assert renderer.is_valid_for_type(_hlil_of_session(1), bn.IntegerType(4))
    assert not renderer.is_valid_for_type(_hlil_of_session(2), bn.IntegerType(4))
    assert not renderer.is_valid_for_type(_hlil_of_session(2), bn.IntegerType(8))
    adapter.INLINE.clear_view(("session", 1))
    assert not renderer.is_valid_for_type(_hlil_of_session(1), bn.IntegerType(4))


def test_register_renderer_once():
    assert adapter.register_renderer()
    assert adapter.register_renderer()
    assert len(bn.ConstantRenderer._registered_renderers) == 1
    assert bn.ConstantRenderer._registered_renderers[0].renderer_name == "HashForge"


# --------------------------------------------------------------------------- tables

def _table_view():
    hashes = [A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "VirtualAlloc", "ExitProcess")]
    data = bytearray(0x200)
    struct.pack_into("<4I", data, 0x40, *hashes)
    struct.pack_into("<3Q", data, 0x100, LLA, GPA, 0x006B8029)
    segments = [bn.Segment(0x500000, 0x200), bn.Segment(0x600000, 0x10, readable=False)]
    bv = bn.BinaryView(bytes(data), start=0x500000, segments=segments, session_id=5)
    bv.set_comment_at(0x500044, "keep this")
    return bv, hashes


def test_scan_view_finds_dword_and_qword_tables():
    bv, hashes = _table_view()
    result = adapter.scan_view(bv, resolver())
    found = [(start + hit.offset, hit.count, hit.word_size) for start, hit in result.tables]
    assert found == [(0x500040, 4, 4), (0x500100, 3, 8)]
    assert result.comments == 7 and bv.transactions == 1
    assert bv.get_comment_at(0x500044) == "keep this\n" + comment_line(
        hashes[1], [Match("ror13", "kernel32.dll!GetProcAddress")]
    )
    assert bv.get_comment_at(0x500110).startswith(f"{MARKER} 0x006b8029 = ws2_32.dll!WSAStartup")
    state = adapter.load_state(bv)
    assert (0x500040, None) in state.comments and len(state.values) == 7


def test_scan_view_options():
    bv, _ = _table_view()
    assert adapter.scan_view(bv, resolver(), min_run=5).tables == []
    quiet = adapter.scan_view(bv, resolver(), add_comments=False, word_sizes=(4,))
    assert len(quiet.tables) == 1 and quiet.comments == 0
    assert bv.get_comment_at(0x500040) == ""
    cancelled = adapter.scan_view(bv, resolver(), should_cancel=lambda: True)
    assert cancelled.cancelled and cancelled.tables == []


def test_iter_readable_regions_caps_size():
    bv, _ = _table_view()
    regions = list(adapter.iter_readable_regions(bv, max_bytes=0x80))
    assert [(start, len(data)) for start, data in regions] == [(0x500000, 0x80)]
    assert any("first 0x80 bytes" in text for _, text, _ in bn.LOG)
    empty = bn.BinaryView(b"", segments=[bn.Segment(0x1000, 0x10)])
    assert list(adapter.iter_readable_regions(empty)) == []


# --------------------------------------------------------------------------- exports and cleanup

def test_export_names_uses_raw_names_of_exported_symbols():
    bv = make_view()
    S, B = bn.SymbolType, bn.SymbolBinding
    for symbol in (
        bn.CoreSymbol(S.FunctionSymbol, 0x1000, "Foo::bar", raw_name="?bar@Foo@@QAEXXZ"),
        bn.CoreSymbol(S.FunctionSymbol, 0x1010, "LoadLibraryA"),
        bn.CoreSymbol(S.FunctionSymbol, 0x1020, "LoadLibraryA"),
        bn.CoreSymbol(S.FunctionSymbol, 0x1030, "internal", binding=B.LocalBinding),
        bn.CoreSymbol(S.DataSymbol, 0x2000, "g_table", binding=B.WeakBinding),
        bn.CoreSymbol(S.ImportedFunctionSymbol, 0x3000, "Sleep"),
        bn.CoreSymbol(S.FunctionSymbol, 0x1040, ""),
    ):
        bv.add_symbol(symbol)
    assert adapter.export_names(bv) == ["?bar@Foo@@QAEXXZ", "LoadLibraryA", "g_table"]


def test_clear_annotations_removes_only_hashforge_lines():
    bv, func, other = _resolvable_view()
    adapter.resolve_functions(bv, [func, other], resolver())
    table_bv, _ = _table_view()
    adapter.scan_view(table_bv, resolver())
    # a comment recorded for a function that no longer exists falls back to the view
    state = adapter.load_state(bv)
    state.record_comment(0x409000, 0x409000)
    adapter.save_state(bv, state)
    bv.set_comment_at(0x409000, comment_line(LLA, [Match("ror13_additive", "kernel32.dll!LoadLibraryA")]))

    func.set_comment_at(0x40100F, "analyst replaced the HashForge line")
    assert adapter.clear_annotations(bv) == 3
    assert func.get_comment_at(0x40100F) == "analyst replaced the HashForge line"
    assert func.get_comment_at(0x401000) == "analyst: decrypts config"
    assert func.get_comment_at(0x401005) == ""
    assert bv.get_comment_at(0x409000) == ""
    assert adapter.STATE_KEY not in bv.metadata
    assert adapter.INLINE.lookup(("session", 3), LLA) is None
    assert adapter.clear_annotations(bv) == 0

    assert adapter.clear_annotations(table_bv) == 7
    assert table_bv.get_comment_at(0x500044) == "keep this"
    assert table_bv.comments == {0x500044: "keep this"}


def test_log_levels():
    for level in ("debug", "info", "warn", "error", "other"):
        adapter.log(level, f"message {level}")
    assert [entry[0] for entry in bn.LOG] == ["debug", "info", "warn", "error", "info"]


# --------------------------------------------------------------------------- robustness and limits

def _warnings():
    return [text for level, text, _ in bn.LOG if level == "warn"]


def test_a_failing_function_is_skipped_not_fatal():
    class Unreadable(bn.Function):
        @property
        def instructions(self):
            raise RecursionError("maximum recursion depth exceeded")

    bv = make_view(session_id=31)
    first = bv.add_function(0x401000, "first", [(push(LLA), 0x401000)])
    broken = Unreadable(bv, 0x402000, "deeply_nested")
    last = bv.add_function(0x403000, "last", [(push(GPA), 0x403000)])
    progress = []
    result = adapter.resolve_functions(bv, [first, broken, last], resolver(), progress=lambda d, t: progress.append((d, t)))
    assert result.skipped == 1 and result.functions == 2 and result.comments == 2
    assert first.get_comment_at(0x401000).startswith(MARKER) and last.get_comment_at(0x403000).startswith(MARKER)
    assert progress[-1] == (3, 3)
    assert any(level == "debug" and "skipped function at 0x402000" in text for level, text, _ in bn.LOG)


@pytest.mark.parametrize(
    "stored",
    [
        json.dumps({"format": "hashforge-state", "version": 2, "values": [], "comments": [[1, None]]}),
        "{not json",
        123,
    ],
)
def test_unreadable_stored_state_is_never_overwritten(stored):
    bv, func, other = _resolvable_view()
    bv.store_metadata(adapter.STATE_KEY, stored)
    with pytest.raises(adapter.StoredStateError):
        adapter.resolve_functions(bv, [func, other], resolver())
    assert bv.metadata[adapter.STATE_KEY] == stored
    assert func.comments == {0x401000: "analyst: decrypts config"} and bv.transactions == 0
    table_bv, _ = _table_view()
    table_bv.store_metadata(adapter.STATE_KEY, stored)
    with pytest.raises(adapter.StoredStateError):
        adapter.scan_view(table_bv, resolver())
    assert table_bv.metadata[adapter.STATE_KEY] == stored
    assert table_bv.comments == {0x500044: "keep this"} and table_bv.transactions == 0
    assert adapter.INLINE.views() == []
    # the tolerant load used by Clear and by reopening a database still treats it as empty
    assert adapter.load_state(bv) == ResolvedState()


def test_full_state_writes_only_comments_it_can_record(monkeypatch):
    monkeypatch.setattr(S, "MAX_STATE_COMMENTS", 1)
    bv = make_view(session_id=32)
    func = bv.add_function(0x401000, "f", [(push(LLA), 0x401000), (push(GPA), 0x401005)])
    result = adapter.resolve_functions(bv, [func], resolver())
    assert result.comments == 1 and len(result.resolved) == 2
    assert set(func.comments) == {0x401000}
    assert "HashForge state is full; 1 further comment(s) were not written" in _warnings()
    assert adapter.load_state(bv).comments == {(0x401000, 0x401000)}
    assert adapter.clear_annotations(bv) == 1
    assert func.comments == {}


def test_full_state_in_a_table_scan(monkeypatch):
    monkeypatch.setattr(S, "MAX_STATE_COMMENTS", 2)
    bv, _ = _table_view()
    result = adapter.scan_view(bv, resolver(), word_sizes=(4,))
    assert result.comments == 2
    assert "HashForge state is full; 2 further comment(s) were not written" in _warnings()
    assert adapter.clear_annotations(bv) == 2
    assert bv.comments == {0x500044: "keep this"}


def test_scan_stops_at_the_entry_budget(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_SCAN_ENTRIES", 10)
    data = struct.pack("<40I", *(A.ror13(("LoadLibraryA", "GetProcAddress", "VirtualAlloc")[i % 3]) for i in range(40)))
    bv = bn.BinaryView(data, start=0x500000, session_id=33)
    result = adapter.scan_view(bv, resolver())
    assert sum(hit.count for _, hit in result.tables) == 10
    assert result.comments == 10 and len(bv.comments) == 10
    assert "stopped after 10 hash-table entries; later tables were not scanned" in _warnings()


def test_scan_cancelled_inside_a_segment_keeps_what_it_found(monkeypatch):
    monkeypatch.setattr(scanner, "POLL_WORDS", 4)
    names = ("LoadLibraryA", "GetProcAddress", "VirtualAlloc")
    data = b"".join(struct.pack("<4I", *(A.ror13(name) for name in names), 0) for _ in range(10))
    bv = bn.BinaryView(data, start=0x500000, session_id=34)
    calls = []

    def cancel():
        calls.append(None)
        return len(calls) >= 3  # before the scan, first poll, second poll

    result = adapter.scan_view(bv, resolver(), should_cancel=cancel)
    assert result.cancelled is True
    assert [(start + hit.offset, hit.count) for start, hit in result.tables] == [(0x500000, 3), (0x500010, 3)]
    assert result.comments == 6 and sorted(bv.comments) == [0x500000, 0x500004, 0x500008, 0x500010, 0x500014, 0x500018]
    assert len(adapter.load_state(bv).comments) == 6


def test_scan_progress_counts_bytes_over_segments_and_word_sizes(monkeypatch):
    monkeypatch.setattr(scanner, "POLL_WORDS", 16)
    bv, _ = _table_view()
    seen = []
    adapter.scan_view(bv, resolver(), progress=lambda done, total: seen.append((done, total)))
    assert seen and all(total == 0x200 * 2 for _, total in seen)
    done = [value for value, _ in seen]
    assert done == sorted(done) and done[-1] == 0x200 * 2


def test_total_scan_bytes_are_capped(monkeypatch):
    data = bytearray(0x400)
    segments = [bn.Segment(0x500000, 0x200), bn.Segment(0x500200, 0x200)]
    bv = bn.BinaryView(bytes(data), start=0x500000, segments=segments)
    monkeypatch.setattr(adapter, "MAX_TOTAL_SCAN_BYTES", 0x300)
    regions = list(adapter.iter_readable_regions(bv))
    assert [(start, len(chunk)) for start, chunk in regions] == [(0x500000, 0x200)]
    assert any("the segment at 0x500200 and later ones were not scanned" in text for text in _warnings())
    monkeypatch.setattr(adapter, "MAX_TOTAL_SCAN_BYTES", 0x400)
    assert len(list(adapter.iter_readable_regions(bv))) == 2


def test_clear_leaves_comments_without_a_hashforge_line_alone():
    bv = make_view(session_id=35)
    func = bv.add_function(0x401000, "f")
    func.set_comment_at(0x401000, "a\r\nb\n")
    state = ResolvedState()
    state.record_comment(0x401000, 0x401000)
    adapter.save_state(bv, state)
    writes = []
    original = func.set_comment_at
    func.set_comment_at = lambda address, text: (writes.append(address), original(address, text))
    assert adapter.clear_annotations(bv) == 0
    assert writes == [] and func.get_comment_at(0x401000) == "a\r\nb\n"
    assert adapter.STATE_KEY not in bv.metadata


def test_clear_annotations_can_be_cancelled_and_resumed():
    bv, func, other = _resolvable_view()
    adapter.resolve_functions(bv, [func, other], resolver())
    calls = []

    def cancel_after_one():
        calls.append(None)
        return len(calls) > 1

    progress = []
    assert adapter.clear_annotations(bv, should_cancel=cancel_after_one, progress=lambda d, t: progress.append((d, t))) == 1
    assert progress == [(0, 3)]
    assert func.get_comment_at(0x401005).startswith(MARKER)  # not reached before the cancel
    assert adapter.STATE_KEY in bv.metadata and adapter.INLINE.lookup(("session", 3), LLA)
    assert adapter.clear_annotations(bv) == 2
    assert func.get_comment_at(0x401000) == "analyst: decrypts config" and adapter.STATE_KEY not in bv.metadata


def test_concurrent_tasks_keep_each_others_state_records():
    names = ("LoadLibraryA", "GetProcAddress", "VirtualAlloc")
    data = bytearray(0x100)
    struct.pack_into("<3I", data, 0x80, *(A.ror13(name) for name in names))
    bv = bn.BinaryView(bytes(data), start=0x500000, session_id=36)
    func = bv.add_function(0x500000, "f", [(push(LLA), 0x500000)])
    entered = threading.Event()
    release = threading.Event()
    original = func.set_comment_at

    def blocking_set_comment_at(address, text):
        entered.set()
        assert release.wait(30)
        original(address, text)

    func.set_comment_at = blocking_set_comment_at
    errors = []

    def run(action):
        try:
            action()
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    first = threading.Thread(target=run, args=(lambda: adapter.resolve_functions(bv, [func], resolver()),))
    second = threading.Thread(target=run, args=(lambda: adapter.scan_view(bv, resolver(), word_sizes=(4,)),))
    first.start()
    assert entered.wait(30)
    second.start()
    second.join(timeout=0.5)
    assert second.is_alive()  # waits for the first task's annotate phase
    release.set()
    first.join(30)
    second.join(30)
    assert not first.is_alive() and not second.is_alive() and errors == []
    comments = adapter.load_state(bv).comments
    assert (0x500000, 0x500000) in comments
    assert {(0x500080, None), (0x500084, None), (0x500088, None)} <= comments


def test_module_name_prefers_the_project_file_name():
    class ProjectFile:
        def __init__(self, name):
            self.name = name

    staged = "D:\\work\\proj.bnpr\\data\\4f\\4f2a9c0e-11aa-4bbb-8ccc-0123456789ab"
    bv = bn.BinaryView(b"", filename=staged, original_filename=staged)
    bv.project_file = ProjectFile("KERNEL32.dll")
    assert adapter.module_name(bv) == "kernel32.dll"
    bv.project_file = ProjectFile("ntdll.dll.bndb")
    assert adapter.module_name(bv) == "ntdll.dll"
    bv.project_file = None
    bv.file.project_file = ProjectFile("ws2_32.dll")
    assert adapter.module_name(bv) == "ws2_32.dll"

    class Broken:
        @property
        def name(self):
            raise RuntimeError("closed project")

    bv.file.project_file = Broken()
    assert adapter.module_name(bv) == staged.rsplit("\\", 1)[-1]


def test_scan_reads_words_in_the_view_byte_order():
    hashes = [A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "VirtualAlloc", "ExitProcess")]
    bv = bn.BinaryView(struct.pack(">4I", *hashes), start=0x500000, session_id=71)
    bv.endianness = 1  # Endianness.BigEndian
    result = adapter.scan_view(bv, resolver(), word_sizes=(4,))
    assert [(start, hit.count) for start, hit in result.tables] == [(0x500000, 4)]
    assert adapter.is_big_endian(bv) and not adapter.is_big_endian(bn.BinaryView(b""))


def test_scan_warns_when_the_rest_of_the_budget_cannot_hold_a_table(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_SCAN_ENTRIES", 7)
    table = [A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "VirtualAlloc")]
    words = [table[index % 3] for index in range(5)] + [0] + [table[index % 3] for index in range(10)]
    bv = bn.BinaryView(struct.pack(f"<{len(words)}I", *words), start=0x500000, session_id=72)
    result = adapter.scan_view(bv, resolver(), word_sizes=(4,))
    assert sum(hit.count for _, hit in result.tables) == 5
    assert any("2 left of the limit of 7 cannot hold a table of 3" in text for text in _warnings())


def _many_hits_view(session_id, count):
    bv = make_view(session_id=session_id)
    first = bv.add_function(0x401000, "many", [(push(LLA), 0x401000 + 5 * index) for index in range(count)])
    second = bv.add_function(0x402000, "more", [(push(GPA), 0x402000)])
    return bv, first, second


def test_cancel_while_comments_are_written_stops_the_writing():
    bv, first, second = _many_hits_view(81, 600)
    flag = []
    result = adapter.resolve_functions(
        bv, [first, second], resolver(), progress=lambda done, total: flag.append(done == total),
        should_cancel=lambda: bool(flag) and flag[-1],
    )
    assert result.cancelled and result.comments == adapter.WRITE_POLL_EVERY - 1
    assert len(adapter.load_state(bv).comments) == result.comments  # every written comment stays removable
    assert adapter.clear_annotations(bv) == result.comments


def test_cancel_before_the_writing_still_annotates_what_was_collected():
    bv, first, second = _many_hits_view(82, 600)
    calls = []

    def cancel_after_first():
        calls.append(1)
        return len(calls) > 1

    result = adapter.resolve_functions(bv, [first, second], resolver(), should_cancel=cancel_after_first)
    assert result.cancelled and result.functions == 1 and result.comments == 600


def _colliding_resolver(count=20):
    from hashforge.core.corpus import CorpusLookup

    labels = [f"m{i}.dll!f{i}" for i in range(count)]
    return Resolver(CorpusLookup(("a",), labels, [(0x55555555, 0, i) for i in range(count)]), max_matches=8)


def test_resolve_reports_matches_beyond_the_resolver_cap():
    bv = make_view(session_id=91)
    func = bv.add_function(0x401000, "f", [(push(0x55555555), 0x401000)])
    result = adapter.resolve_functions(bv, [func], _colliding_resolver())
    assert result.comments == 1
    assert func.get_comment_at(0x401000).endswith(" (+16 more)")
    assert adapter.INLINE.lookup(("session", 91), 0x55555555) == "m0!f0 (+19)"
    assert sum("1 constant(s) have more than 8 matches" in text for text in _warnings()) == 1


def test_scan_reports_tables_beyond_the_resolver_cap():
    data = struct.pack("<4I", 0x55555555, 0x55555555, 0x55555555, 0)
    bv = bn.BinaryView(data, start=0x500000, session_id=92)
    # min_run=1: equal words still form a table
    result = adapter.scan_view(bv, _colliding_resolver(), min_run=1, word_sizes=(4,))
    assert result.comments == 3
    assert bv.get_comment_at(0x500000).endswith(" (+16 more)")
    assert sum("1 constant(s) have more than 8 matches" in text for text in _warnings()) == 1


def test_scan_warns_when_a_segment_reaches_the_hit_cap(monkeypatch):
    import functools

    monkeypatch.setattr(adapter, "scan_tables_with", functools.partial(scanner.scan_tables_with, max_hits=2))
    table = [A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "VirtualAlloc")]
    words = (table + [0]) * 5
    bv = bn.BinaryView(struct.pack(f"<{len(words)}I", *words), start=0x500000, session_id=93)
    result = adapter.scan_view(bv, resolver(), word_sizes=(4,))
    assert len(result.tables) == 2 and result.truncated
    assert any("stopped at the limit of 2 4-byte hash tables in the segment at 0x500000" in text for text in _warnings())


def test_complete_scan_is_not_truncated():
    bv, _ = _table_view()
    assert not adapter.scan_view(bv, resolver()).truncated


# --------------------------------------------------------------------------- unaligned tables

def _unaligned_view(session_id=51):
    hashes = [A.ror13(name) for name in ("LoadLibraryA", "GetProcAddress", "VirtualAlloc")]
    data = bytearray(0x80)
    struct.pack_into("<3I", data, 0x23, *hashes)  # packed at an odd offset, as in shellcode
    return bn.BinaryView(bytes(data), start=0x500000, session_id=session_id), hashes


def test_unaligned_tables_are_found_only_when_asked_for():
    bv, hashes = _unaligned_view()
    assert adapter.scan_view(bv, resolver(), word_sizes=(4,)).tables == []
    assert bv.comments == {}
    result = adapter.scan_view(bv, resolver(), word_sizes=(4,), unaligned=True)
    assert [(start + hit.offset, hit.count) for start, hit in result.tables] == [(0x500023, 3)]
    assert [entry.value for entry in result.tables[0][1].entries] == hashes
    assert sorted(bv.comments) == [0x500023, 0x500027, 0x50002B]
    assert result.comments == 3 and not result.truncated


def test_unaligned_scan_keeps_aligned_tables_and_progress_totals(monkeypatch):
    monkeypatch.setattr(scanner, "POLL_WORDS", 16)
    bv, _ = _table_view()
    aligned = adapter.scan_view(bv, resolver())
    bv2, _ = _table_view()
    seen = []
    unaligned = adapter.scan_view(bv2, resolver(), unaligned=True, progress=lambda done, total: seen.append((done, total)))
    as_tuples = lambda result: [(start + hit.offset, hit.count, hit.word_size) for start, hit in result.tables]  # noqa: E731
    assert set(as_tuples(aligned)) <= set(as_tuples(unaligned))
    assert seen and all(total == 0x200 * 2 for _, total in seen)
    done = [value for value, _ in seen]
    assert done == sorted(done) and done[-1] == 0x200 * 2 and max(done) <= 0x200 * 2


# --------------------------------------------------------------------------- per-view state locks

def test_state_lock_is_shared_per_view_and_separate_between_views():
    first = make_view(session_id=61)
    same = make_view(session_id=61)
    other = make_view(session_id=62)
    lock = adapter.state_lock(first)
    assert adapter.state_lock(same) is lock
    assert adapter.state_lock(other) is not lock


def test_a_long_task_on_one_view_does_not_block_another_view():
    names = ("LoadLibraryA", "GetProcAddress", "VirtualAlloc")
    bv = make_view(session_id=63)
    func = bv.add_function(0x401000, "f", [(push(LLA), 0x401000)])
    data = bytearray(0x40)
    struct.pack_into("<3I", data, 0x10, *(A.ror13(name) for name in names))
    other = bn.BinaryView(bytes(data), start=0x500000, session_id=64)
    entered = threading.Event()
    release = threading.Event()
    original = func.set_comment_at

    def blocking_set_comment_at(address, text):
        entered.set()
        assert release.wait(30)
        original(address, text)

    func.set_comment_at = blocking_set_comment_at
    errors = []
    results = {}

    def run(key, action):
        try:
            results[key] = action()
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    first = threading.Thread(target=run, args=("resolve", lambda: adapter.resolve_functions(bv, [func], resolver())))
    first.start()
    try:
        assert entered.wait(30)  # the first view's annotate phase holds its state lock
        second = threading.Thread(
            target=run, args=("scan", lambda: adapter.scan_view(other, resolver(), word_sizes=(4,)))
        )
        second.start()
        second.join(30)
        assert not second.is_alive()  # finished while the first view's task was still blocked
        assert first.is_alive()
        assert len(results["scan"].tables) == 1 and results["scan"].comments == 3
        cleared = threading.Thread(target=run, args=("clear", lambda: adapter.clear_annotations(other)))
        cleared.start()
        cleared.join(30)
        assert not cleared.is_alive() and results["clear"] == 3
    finally:
        release.set()
        first.join(30)
    assert errors == [] and not first.is_alive()
    assert results["resolve"].comments == 1

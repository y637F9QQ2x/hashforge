from __future__ import annotations

import struct

import binaryninja as bn
import pytest

from hashforge import bn_adapter as adapter
from hashforge.core import algorithms as A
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


def test_renderer_disabled_or_empty():
    renderer = adapter.HashConstantRenderer()
    assert not renderer.is_valid_for_type(None, bn.IntegerType(4))  # nothing resolved yet
    adapter.INLINE.set_view(("session", 1), {LLA: "kernel32!LoadLibraryA"})
    assert renderer.is_valid_for_type(None, bn.IntegerType(4))
    adapter.INLINE.enabled = False
    assert not renderer.is_valid_for_type(None, bn.IntegerType(4))

    class Exploding(bn.IntegerType):
        @property
        def width(self):
            raise RuntimeError("ffi failure")

    adapter.INLINE.enabled = True
    assert not renderer.is_valid_for_type(None, Exploding())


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

"""Binary Ninja glue.

This module is the only place (besides ``plugin.py``) that imports
``binaryninja``.  It converts BN objects into the core models (constants,
data regions, export names), applies results back (comments, metadata) and
hosts the inline :class:`HashConstantRenderer`.
"""

from __future__ import annotations

import contextlib
import os
import threading
from dataclasses import dataclass, field
from typing import Callable, Iterator, List, Optional, Sequence, Tuple

import binaryninja
from binaryninja import InstructionTextToken, InstructionTextTokenType, SymbolBinding, SymbolType

from .core.annotate import ConstantRef, ResolvedRef, comment_line, merge_comment, resolve_refs, strip_comment
from .core.errors import ParseError
from .core.resolver import InlineRegistry, Resolver, normalize_constant
from .core.scanner import TableHit, scan_tables_with
from .core.state import ResolvedState

__all__ = [
    "LOGGER_NAME",
    "STATE_KEY",
    "INLINE",
    "ResolveOptions",
    "ResolveResult",
    "ScanResult",
    "log",
    "view_key",
    "module_name",
    "iter_disassembly_constants",
    "iter_il_constants",
    "collect_constants",
    "load_state",
    "save_state",
    "publish_inline",
    "restore_inline",
    "resolve_functions",
    "iter_readable_regions",
    "scan_view",
    "export_names",
    "clear_annotations",
    "HashConstantRenderer",
    "register_renderer",
]

LOGGER_NAME = "HashForge"
STATE_KEY = "hashforge.state"
MAX_REGION_BYTES = 64 * 1024 * 1024
PROGRESS_EVERY = 64

#: Values resolved per open binary view; consulted by the inline renderer.
INLINE = InlineRegistry()

_CONSTANT_TOKENS = frozenset(
    {InstructionTextTokenType.IntegerToken, InstructionTextTokenType.PossibleAddressToken}
)
_EXPORT_BINDINGS = frozenset({SymbolBinding.GlobalBinding, SymbolBinding.WeakBinding})

Progress = Callable[[int, int], None]
ShouldCancel = Callable[[], bool]


def log(level: str, message: str) -> None:
    """Log through Binary Ninja under the HashForge logger name."""
    writer = {
        "debug": binaryninja.log_debug,
        "info": binaryninja.log_info,
        "warn": binaryninja.log_warn,
        "error": binaryninja.log_error,
    }.get(level, binaryninja.log_info)
    writer(message, LOGGER_NAME)


def view_key(bv: object) -> object:
    """Stable identity of a binary view for the inline registry."""
    try:
        return ("session", bv.file.session_id)  # type: ignore[attr-defined]
    except Exception:
        return ("file", getattr(getattr(bv, "file", None), "filename", id(bv)))


def module_name(bv: object) -> str:
    """Lower-case file name of the binary (``kernel32.dll`` for a DLL)."""
    file = bv.file  # type: ignore[attr-defined]
    path = file.original_filename or file.filename or ""
    return os.path.basename(path.replace("\\", "/")).lower()


# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

def iter_disassembly_constants(func: object) -> Iterator[ConstantRef]:
    """Integer operands of every instruction of ``func`` (from disassembly tokens)."""
    start = func.start  # type: ignore[attr-defined]
    name = func.name  # type: ignore[attr-defined]
    for tokens, address in func.instructions:  # type: ignore[attr-defined]
        for token in tokens:
            if token.type not in _CONSTANT_TOKENS:
                continue
            value = normalize_constant(token.value)
            if value is not None:
                yield ConstantRef(address, value, start, name, token.operand, "disassembly")


def _il_constant(instr: object) -> Optional[Tuple[int, object]]:
    if isinstance(instr, (binaryninja.MediumLevelILConst, binaryninja.MediumLevelILConstPtr)):
        return instr.address, instr.constant  # type: ignore[attr-defined]
    return None


def iter_il_constants(func: object) -> Iterator[ConstantRef]:
    """Integer constants of the function's MLIL (catches values built by several instructions)."""
    try:
        il = func.mlil  # type: ignore[attr-defined]
    except Exception:
        return
    if il is None:
        return
    start = func.start  # type: ignore[attr-defined]
    name = func.name  # type: ignore[attr-defined]
    for instr in il.instructions:
        for address, raw in instr.traverse(_il_constant):
            value = normalize_constant(raw)
            if value is not None:
                yield ConstantRef(address, value, start, name, None, "il")


def collect_constants(func: object, use_il: bool = True) -> List[ConstantRef]:
    """Disassembly constants plus IL-only constants (values not seen in the disassembly)."""
    refs = list(iter_disassembly_constants(func))
    if use_il:
        seen = {ref.value for ref in refs}
        refs.extend(ref for ref in iter_il_constants(func) if ref.value not in seen)
    return refs


# ---------------------------------------------------------------------------
# persisted state and inline rendering
# ---------------------------------------------------------------------------

def load_state(bv: object) -> ResolvedState:
    """Read the HashForge state stored in the view (empty when absent or corrupt)."""
    try:
        raw = bv.query_metadata(STATE_KEY)  # type: ignore[attr-defined]
    except KeyError:
        return ResolvedState()
    except Exception as exc:
        log("warn", f"could not read stored state: {exc}")
        return ResolvedState()
    if not isinstance(raw, str):
        log("warn", "ignoring stored state of unexpected type")
        return ResolvedState()
    try:
        return ResolvedState.from_json(raw)
    except ParseError as exc:
        log("warn", f"ignoring corrupt stored state: {exc}")
        return ResolvedState()


def save_state(bv: object, state: ResolvedState) -> None:
    if state:
        bv.store_metadata(STATE_KEY, state.to_json())  # type: ignore[attr-defined]
    else:
        bv.remove_metadata(STATE_KEY)  # type: ignore[attr-defined]


def publish_inline(bv: object, state: ResolvedState, enabled: bool = True) -> None:
    """Make the view's resolved values visible to the inline renderer."""
    INLINE.enabled = enabled
    INLINE.set_view(view_key(bv), state.inline_labels())


def restore_inline(bv: object, enabled: bool = True) -> int:
    """Reload inline labels from stored state (used when a database is reopened)."""
    state = load_state(bv)
    if state.values:
        publish_inline(bv, state, enabled)
    return len(state.values)


def _undo_group(bv: object):
    transaction = getattr(bv, "undoable_transaction", None)
    return transaction() if transaction is not None else contextlib.nullcontext()


# ---------------------------------------------------------------------------
# resolution
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ResolveOptions:
    add_comments: bool = True
    use_il: bool = True
    inline: bool = True


@dataclass
class ResolveResult:
    resolved: List[ResolvedRef] = field(default_factory=list)
    functions: int = 0
    comments: int = 0
    cancelled: bool = False


def resolve_functions(
    bv: object,
    functions: Sequence[object],
    resolver: Resolver,
    options: ResolveOptions = ResolveOptions(),
    progress: Optional[Progress] = None,
    should_cancel: Optional[ShouldCancel] = None,
) -> ResolveResult:
    """Resolve constants of ``functions`` and annotate the hits.

    Constants are collected first; comments are then written in one undo group
    and the state is persisted in the view's metadata.
    """
    result = ResolveResult()
    per_function: List[Tuple[object, List[ResolvedRef]]] = []
    total = len(functions)
    for index, func in enumerate(functions):
        if should_cancel is not None and should_cancel():
            result.cancelled = True
            break
        if progress is not None and index % PROGRESS_EVERY == 0:
            progress(index, total)
        resolved = resolve_refs(collect_constants(func, options.use_il), resolver)
        result.functions += 1
        if resolved:
            per_function.append((func, resolved))
            result.resolved.extend(resolved)
    if progress is not None:
        progress(result.functions, total)
    if not per_function:
        return result

    state = load_state(bv)
    with _undo_group(bv):
        for func, resolved in per_function:
            for item in resolved:
                state.record(item.ref.value, item.matches)
                if not options.add_comments:
                    continue
                line = comment_line(item.ref.value, item.matches, resolver.xor_key)
                address = item.ref.address
                func.set_comment_at(address, merge_comment(func.get_comment_at(address), line))  # type: ignore[attr-defined]
                state.record_comment(address, func.start)  # type: ignore[attr-defined]
                result.comments += 1
    save_state(bv, state)
    publish_inline(bv, state, options.inline)
    return result


# ---------------------------------------------------------------------------
# table scanning
# ---------------------------------------------------------------------------

def iter_readable_regions(bv: object, max_bytes: int = MAX_REGION_BYTES) -> Iterator[Tuple[int, bytes]]:
    """``(start, data)`` for every readable segment (each capped at ``max_bytes``)."""
    for segment in bv.segments:  # type: ignore[attr-defined]
        if not segment.readable:
            continue
        length = min(segment.length, max_bytes)
        if segment.length > max_bytes:
            log("warn", f"scanning only the first {max_bytes:#x} bytes of the segment at {segment.start:#x}")
        data = bv.read(segment.start, length)  # type: ignore[attr-defined]
        if data:
            yield segment.start, data


@dataclass
class ScanResult:
    tables: List[Tuple[int, TableHit]] = field(default_factory=list)
    comments: int = 0
    cancelled: bool = False


def scan_view(
    bv: object,
    resolver: Resolver,
    min_run: int = 3,
    word_sizes: Sequence[int] = (4, 8),
    add_comments: bool = True,
    inline: bool = True,
    should_cancel: Optional[ShouldCancel] = None,
) -> ScanResult:
    """Find hash tables in readable segments and comment every entry."""
    result = ScanResult()
    for start, data in iter_readable_regions(bv):
        for word_size in word_sizes:
            if should_cancel is not None and should_cancel():
                result.cancelled = True
                break
            for hit in scan_tables_with(data, word_size, resolver.resolve_word, min_run=min_run):
                result.tables.append((start, hit))
        if result.cancelled:
            break
    if not result.tables:
        return result
    state = load_state(bv)
    with _undo_group(bv):
        for start, hit in result.tables:
            for entry in hit.entries:
                matches = resolver.resolve(entry.value)  # non-empty: the scanner resolved this word
                state.record(entry.value, matches)
                if not add_comments:
                    continue
                address = start + entry.offset
                line = comment_line(entry.value, matches, resolver.xor_key)
                bv.set_comment_at(address, merge_comment(bv.get_comment_at(address), line))  # type: ignore[attr-defined]
                state.record_comment(address, None)
                result.comments += 1
    save_state(bv, state)
    publish_inline(bv, state, inline)
    return result


# ---------------------------------------------------------------------------
# exports and cleanup
# ---------------------------------------------------------------------------

def export_names(bv: object) -> List[str]:
    """Names of exported function and data symbols, as stored in the export table.

    ``raw_name`` is used because hashes are computed over the stored (for C++
    exports: decorated) name, not over the demangled display name.
    """
    names: List[str] = []
    seen = set()
    for symbol_type in (SymbolType.FunctionSymbol, SymbolType.DataSymbol):
        for symbol in bv.get_symbols_of_type(symbol_type):  # type: ignore[attr-defined]
            if symbol.binding not in _EXPORT_BINDINGS:
                continue
            name = symbol.raw_name
            if name and name not in seen:
                seen.add(name)
                names.append(name)
    return names


def clear_annotations(bv: object) -> int:
    """Remove HashForge comment lines and stored state; returns comments changed."""
    state = load_state(bv)
    changed = 0
    with _undo_group(bv):
        for address, function_start in sorted(state.comments, key=lambda item: (item[0], item[1] or 0)):
            target = bv
            if function_start is not None:
                func = bv.get_function_at(function_start)  # type: ignore[attr-defined]
                if func is not None:
                    target = func
            existing = target.get_comment_at(address)  # type: ignore[attr-defined]
            cleaned = strip_comment(existing)
            if cleaned != (existing or ""):
                target.set_comment_at(address, cleaned)  # type: ignore[attr-defined]
                changed += 1
    bv.remove_metadata(STATE_KEY)  # type: ignore[attr-defined]
    INLINE.clear_view(view_key(bv))
    return changed


# ---------------------------------------------------------------------------
# inline constant renderer
# ---------------------------------------------------------------------------

_RendererBase = getattr(binaryninja, "ConstantRenderer", None)
_IntegerType = getattr(binaryninja, "IntegerType", None)
_EnumerationType = getattr(binaryninja, "EnumerationType", None)
_RENDERING = threading.local()

if _RendererBase is not None and _IntegerType is not None:

    class HashConstantRenderer(_RendererBase):  # type: ignore[misc, valid-type]
        """Renders resolved hashes in decompiled code as ``0x726774c /* kernel32!LoadLibraryA */``."""

        renderer_name = "HashForge"

        def is_valid_for_type(self, func: object, type: object) -> bool:  # noqa: A002 - BN signature
            try:
                if not INLINE.enabled or not INLINE.has_entries():
                    return False
                if _EnumerationType is not None and isinstance(type, _EnumerationType):
                    return False
                return isinstance(type, _IntegerType) and type.width in (4, 8)  # type: ignore[attr-defined]
            except Exception:
                return False

        def render_constant(self, instr, type, val, tokens, settings, precedence) -> bool:  # noqa: A002
            if getattr(_RENDERING, "active", False):
                return False  # never recurse if the core renders the integer through renderers again
            try:
                value = normalize_constant(val)
                if value is None or not INLINE.known(value):
                    return False
                label = INLINE.lookup(view_key(instr.function.view), value)
                if label is None:
                    return False
                _RENDERING.active = True
                try:
                    tokens.append_integer_text_token(instr, val, type.width)
                finally:
                    _RENDERING.active = False
                tokens.append(InstructionTextToken(InstructionTextTokenType.CommentToken, f" /* {label} */"))
                return True
            except Exception:
                return False

else:  # pragma: no cover - Binary Ninja builds without constant renderers
    HashConstantRenderer = None  # type: ignore[assignment, misc]


_RENDERER: List[object] = []


def register_renderer() -> bool:
    """Register the inline renderer once; returns False when unavailable."""
    if _RENDERER:
        return True
    if HashConstantRenderer is None:  # pragma: no cover - see above
        log("warn", "this Binary Ninja build has no ConstantRenderer API; inline rendering is disabled")
        return False
    renderer = HashConstantRenderer()
    renderer.register()
    _RENDERER.append(renderer)
    return True

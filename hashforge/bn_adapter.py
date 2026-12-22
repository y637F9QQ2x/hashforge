"""Binary Ninja glue.

This module is the only place (besides ``plugin.py``) that imports
``binaryninja``.  It converts BN objects into the core models (constants,
data regions, export names), applies results back (comments, metadata) and
hosts the inline :class:`HashConstantRenderer`.
"""

from __future__ import annotations

import contextlib
import functools
import os
import threading
import weakref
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
    "MAX_SCAN_ENTRIES",
    "MAX_TOTAL_SCAN_BYTES",
    "StoredStateError",
    "ResolveOptions",
    "ResolveResult",
    "ScanResult",
    "log",
    "view_key",
    "state_lock",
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
#: Readable segment bytes one table scan reads in total.
MAX_TOTAL_SCAN_BYTES = 512 * 1024 * 1024
#: Hash-table entries one table scan reports in total (each gets a comment).
MAX_SCAN_ENTRIES = 100_000
PROGRESS_EVERY = 64

#: Values resolved per open binary view; consulted by the inline renderer.
INLINE = InlineRegistry()

#: Guards :data:`_STATE_LOCKS`.
_STATE_LOCKS_GUARD = threading.Lock()
#: One lock per binary view (keyed by :func:`view_key`) that serialises every
#: load-modify-save of that view's state, so two HashForge tasks never overwrite
#: each other's records, while tasks on different views do not wait for each other.
#: A lock is dropped once no task holds a reference to it.
_STATE_LOCKS: "weakref.WeakValueDictionary[object, threading.Lock]" = weakref.WeakValueDictionary()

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


def state_lock(bv: object) -> threading.Lock:
    """The lock that serialises state updates of ``bv`` (shared by every task on the same view)."""
    key = view_key(bv)
    with _STATE_LOCKS_GUARD:
        lock = _STATE_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _STATE_LOCKS[key] = lock
        return lock


def is_big_endian(bv: object) -> bool:
    """True when the view's default byte order is big-endian (False when it cannot be read)."""
    try:
        endianness = bv.endianness  # type: ignore[attr-defined]
    except Exception:
        return False
    big = getattr(getattr(binaryninja, "Endianness", None), "BigEndian", 1)
    return bool(endianness == big)


def _project_file_name(bv: object) -> str:
    """Name of the project file the view was opened from, or "" outside a project."""
    try:
        project_file = getattr(bv, "project_file", None) or getattr(bv.file, "project_file", None)  # type: ignore[attr-defined]
        name = project_file.name if project_file is not None else ""
    except Exception:
        return ""
    if not isinstance(name, str):
        return ""
    if name.lower().endswith(".bndb"):  # a database stored in the project: "<binary>.bndb"
        name = name[: -len(".bndb")]
    return name


def module_name(bv: object) -> str:
    """Lower-case file name of the binary (``kernel32.dll`` for a DLL).

    In a Binary Ninja project ``original_filename`` is the path of the staged
    copy inside the project directory, so the project file's name is used.
    """
    file = bv.file  # type: ignore[attr-defined]
    path = _project_file_name(bv) or file.original_filename or file.filename or ""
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

class StoredStateError(ParseError):
    """The view holds HashForge state that cannot be read (corrupt, too large or from a newer version)."""


def load_state(bv: object, strict: bool = False) -> ResolvedState:
    """Read the HashForge state stored in the view.

    Without ``strict`` a missing or unreadable state yields an empty state (and
    a warning).  With ``strict`` only a missing state does; stored state that
    cannot be read raises :class:`StoredStateError`, so callers that would save
    a new state never overwrite records they could not read.
    """
    try:
        raw = bv.query_metadata(STATE_KEY)  # type: ignore[attr-defined]
    except KeyError:
        return ResolvedState()
    except Exception as exc:
        if strict:
            raise StoredStateError(f"could not read stored state: {exc}") from None
        log("warn", f"could not read stored state: {exc}")
        return ResolvedState()
    if not isinstance(raw, str):
        if strict:
            raise StoredStateError("stored state has an unexpected type")
        log("warn", "ignoring stored state of unexpected type")
        return ResolvedState()
    try:
        return ResolvedState.from_json(raw)
    except ParseError as exc:
        if strict:
            raise StoredStateError(str(exc)) from None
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
    with state_lock(bv):
        state = load_state(bv)
        if state.values:
            publish_inline(bv, state, enabled)
        return len(state.values)


def _undo_group(bv: object):
    transaction = getattr(bv, "undoable_transaction", None)
    return transaction() if transaction is not None else contextlib.nullcontext()


#: Values annotated between two cancellation polls while comments are written.
WRITE_POLL_EVERY = 256


def _cancel_poll(should_cancel: Optional[ShouldCancel], processed: int) -> bool:
    """True when the user cancelled; asked once every :data:`WRITE_POLL_EVERY` annotated values."""
    return bool(not processed % WRITE_POLL_EVERY and should_cancel is not None and should_cancel())


def _warn_state_full(values: int, comments: int) -> None:
    if comments:
        log("warn", f"HashForge state is full; {comments} further comment(s) were not written")
    if values:
        log("warn", f"HashForge state is full; {values} resolved value(s) get no inline label")


def _warn_capped(values: int, max_matches: int) -> None:
    if values:
        log(
            "warn",
            f"{values} constant(s) have more than {max_matches} matches; only the first {max_matches} are stored "
            f"(comments still count the others)",
        )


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
    skipped: int = 0


def resolve_functions(
    bv: object,
    functions: Sequence[object],
    resolver: Resolver,
    options: ResolveOptions = ResolveOptions(),
    progress: Optional[Progress] = None,
    should_cancel: Optional[ShouldCancel] = None,
) -> ResolveResult:
    """Resolve constants of ``functions`` and annotate the hits.

    Constants are collected first; a function whose instructions or IL cannot
    be read is skipped (counted in ``skipped``).  Comments are then written in
    one undo group and the state is persisted in the view's metadata; a
    cancel while they are written stops the writing (polled every
    :data:`WRITE_POLL_EVERY` values) and keeps what was written.  Raises
    :class:`StoredStateError`, before anything is written, when the view holds
    state that cannot be read.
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
        try:
            resolved = resolve_refs(collect_constants(func, options.use_il), resolver)
        except Exception as exc:  # e.g. RecursionError from a deeply nested IL expression
            result.skipped += 1
            log("debug", f"skipped function at {func.start:#x}: {exc!r}")  # type: ignore[attr-defined]
            continue
        result.functions += 1
        if resolved:
            per_function.append((func, resolved))
            result.resolved.extend(resolved)
    if progress is not None:
        progress(result.functions + result.skipped, total)
    _warn_capped(len({item.ref.value for item in result.resolved if getattr(item.matches, "capped", False)}),
                 resolver.max_matches)
    if not per_function:
        return result

    refused_values = set()
    refused_comments = 0
    processed = 0
    stopped = False
    # a cancel that came before the writing keeps its partial results whole
    write_cancel = None if result.cancelled else should_cancel
    with state_lock(bv):
        state = load_state(bv, strict=True)
        try:
            with _undo_group(bv):
                for func, resolved in per_function:
                    if stopped:
                        break
                    for item in resolved:
                        processed += 1
                        if _cancel_poll(write_cancel, processed):
                            result.cancelled = stopped = True
                            break
                        if not state.record(item.ref.value, item.matches):
                            refused_values.add(item.ref.value)
                        if not options.add_comments:
                            continue
                        address = item.ref.address
                        # record first, so every comment written stays removable by "Clear"
                        if refused_comments or not state.record_comment(address, func.start):  # type: ignore[attr-defined]
                            refused_comments += 1
                            continue
                        line = comment_line(item.ref.value, item.matches, resolver.xor_key)
                        func.set_comment_at(address, merge_comment(func.get_comment_at(address), line))  # type: ignore[attr-defined]
                        result.comments += 1
        finally:
            save_state(bv, state)
        publish_inline(bv, state, options.inline)
    _warn_state_full(len(refused_values), refused_comments)
    return result


# ---------------------------------------------------------------------------
# table scanning
# ---------------------------------------------------------------------------

def _region_plan(
    bv: object, max_bytes: int, max_total: int
) -> Tuple[List[Tuple[object, int]], Optional[Tuple[object, int]]]:
    """Readable segments to read with their capped lengths, and the first segment left out by ``max_total``."""
    plan: List[Tuple[object, int]] = []
    total = 0
    for segment in bv.segments:  # type: ignore[attr-defined]
        if not segment.readable:
            continue
        length = min(segment.length, max_bytes)
        if total + length > max_total:
            return plan, (segment, total)
        plan.append((segment, length))
        total += length
    return plan, None


def iter_readable_regions(
    bv: object, max_bytes: int = MAX_REGION_BYTES, max_total: Optional[int] = None
) -> Iterator[Tuple[int, bytes]]:
    """``(start, data)`` for every readable segment (each capped at ``max_bytes``).

    Reading stops before the segment that would take the total past
    ``max_total`` (default :data:`MAX_TOTAL_SCAN_BYTES`); a warning names it.
    """
    limit = MAX_TOTAL_SCAN_BYTES if max_total is None else max_total
    plan, left_out = _region_plan(bv, max_bytes, limit)
    for segment, length in plan:
        if segment.length > max_bytes:  # type: ignore[attr-defined]
            log("warn", f"scanning only the first {max_bytes:#x} bytes of the segment at {segment.start:#x}")  # type: ignore[attr-defined]
        data = bv.read(segment.start, length)  # type: ignore[attr-defined]
        if data:
            yield segment.start, data  # type: ignore[attr-defined]
    if left_out is not None:
        segment, read = left_out
        log(
            "warn",
            f"stopped after {read:#x} bytes of readable segments (limit {limit:#x}); the segment at "
            f"{segment.start:#x} and later ones were not scanned",  # type: ignore[attr-defined]
        )


@dataclass
class ScanResult:
    tables: List[Tuple[int, TableHit]] = field(default_factory=list)
    comments: int = 0
    cancelled: bool = False
    #: a scan stopped at a table or entry cap, so later tables may be missing
    truncated: bool = False


def scan_view(
    bv: object,
    resolver: Resolver,
    min_run: int = 3,
    word_sizes: Sequence[int] = (4, 8),
    add_comments: bool = True,
    inline: bool = True,
    should_cancel: Optional[ShouldCancel] = None,
    progress: Optional[Progress] = None,
    unaligned: bool = False,
) -> ScanResult:
    """Find hash tables (words in the view's byte order) in readable segments and comment every entry.

    At most :data:`MAX_SCAN_ENTRIES` table entries are reported.  Cancelling
    keeps the tables found so far; they are annotated.  Raises
    :class:`StoredStateError`, before anything is written, when the view holds
    state that cannot be read.  ``progress(done, total)`` counts scanned bytes
    over all segments and word sizes.  With ``unaligned`` tables are also
    looked for at every byte offset (each misaligned phase is scanned too); the
    scanner reports progress in bytes of the segment for every phase together.
    """
    result = ScanResult()
    step = 1 if unaligned else None
    budget = MAX_SCAN_ENTRIES
    plan, _ = _region_plan(bv, MAX_REGION_BYTES, MAX_TOTAL_SCAN_BYTES)
    total = sum(length for _, length in plan) * len(word_sizes)
    done_before = 0
    used = 0
    big_endian = is_big_endian(bv)

    def cancelled() -> bool:
        return should_cancel is not None and bool(should_cancel())

    for start, data in iter_readable_regions(bv):
        for word_size in word_sizes:
            if cancelled():
                result.cancelled = True
                break
            if budget - used < min_run:  # no further table fits in the budget
                break
            report = None
            if progress is not None:
                report = functools.partial(_report_scan, progress, done_before, total)
            hits = scan_tables_with(
                data, word_size, resolver.resolve_word, min_run=min_run, big_endian=big_endian,
                max_entries=budget - used, should_stop=should_cancel, progress=report, step=step,
            )
            for hit in hits:
                result.tables.append((start, hit))
                used += hit.count
            if hits.stop_reason in ("max_hits", "max_entries"):
                result.truncated = True
            if hits.stop_reason == "max_hits":
                log(
                    "warn",
                    f"stopped at the limit of {len(hits)} {word_size}-byte hash tables in the segment at "
                    f"{start:#x}; later tables in that segment were not scanned",
                )
            done_before += len(data)
            if progress is not None:
                progress(min(done_before, total), total)
            if cancelled():
                result.cancelled = True
                break
        if result.cancelled or budget - used < min_run:
            break
    if used >= budget or budget - used < min_run:
        result.truncated = True
    if used >= budget:
        log("warn", f"stopped after {budget} hash-table entries; later tables were not scanned")
    elif budget - used < min_run:
        log(
            "warn",
            f"stopped after {used} hash-table entries: the {budget - used} left of the limit of {budget} cannot "
            f"hold a table of {min_run}; later tables were not scanned",
        )
    if not result.tables:
        return result

    refused_values = set()
    refused_comments = 0
    capped_values = set()
    processed = 0
    stopped = False
    # a cancel that came before the writing keeps its partial results whole
    write_cancel = None if result.cancelled else should_cancel
    with state_lock(bv):
        state = load_state(bv, strict=True)
        try:
            with _undo_group(bv):
                for start, hit in result.tables:
                    if stopped:
                        break
                    for entry in hit.entries:
                        processed += 1
                        if _cancel_poll(write_cancel, processed):
                            result.cancelled = stopped = True
                            break
                        matches = resolver.resolve(entry.value)  # non-empty: the scanner resolved this word
                        if getattr(matches, "capped", False):
                            capped_values.add(entry.value)
                        if not state.record(entry.value, matches):
                            refused_values.add(entry.value)
                        if not add_comments:
                            continue
                        address = start + entry.offset
                        # record first, so every comment written stays removable by "Clear"
                        if refused_comments or not state.record_comment(address, None):
                            refused_comments += 1
                            continue
                        line = comment_line(entry.value, matches, resolver.xor_key)
                        bv.set_comment_at(address, merge_comment(bv.get_comment_at(address), line))  # type: ignore[attr-defined]
                        result.comments += 1
        finally:
            save_state(bv, state)
        publish_inline(bv, state, inline)
    _warn_state_full(len(refused_values), refused_comments)
    _warn_capped(len(capped_values), resolver.max_matches)
    return result


def _report_scan(progress: Progress, done_before: int, total: int, done: int) -> None:
    progress(min(done_before + done, total), total)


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


def clear_annotations(
    bv: object,
    should_cancel: Optional[ShouldCancel] = None,
    progress: Optional[Progress] = None,
) -> int:
    """Remove HashForge comment lines and stored state; returns comments changed.

    When ``should_cancel()`` returns True the function returns early and keeps
    the stored state and the inline labels, so running it again finishes the
    job (removing lines is idempotent).
    """
    with state_lock(bv):
        state = load_state(bv)
        records = sorted(state.comments, key=lambda item: (item[0], item[1] or 0))
        total = len(records)
        changed = 0
        with _undo_group(bv):
            for index, (address, function_start) in enumerate(records):
                if should_cancel is not None and should_cancel():
                    return changed
                if progress is not None and index % PROGRESS_EVERY == 0:
                    progress(index, total)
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
        if progress is not None:
            progress(total, total)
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
                if not INLINE.has_view(view_key(func.view)):  # type: ignore[attr-defined]
                    return False  # nothing resolved in this view: leave its constants to the core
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

"""HashForge plugin registration: settings, commands and background tasks.

:func:`register` is idempotent; the package entry point calls it once when
Binary Ninja loads the plugin.
"""

from __future__ import annotations

import functools
import json
import os
import threading
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import binaryninja
from binaryninja import (
    BackgroundTaskThread,
    BinaryViewType,
    MessageBoxButtonResult,
    MessageBoxButtonSet,
    MessageBoxIcon,
    PluginCommand,
    Settings,
)

from . import bn_adapter as adapter
from .core.algorithms import BUILTIN_ALGORITHMS, MASK32, Algorithm, algorithm_names
from .core.annotate import algorithm_counts, corpus_report, identify_report, lookup_report, resolution_report, table_report
from .core.config import parse_custom_algorithms, parse_pairs, parse_u32, parse_xor_key, select_algorithms
from .core.corpus import (
    MAX_DECOMPRESSED_BYTES,
    MAX_LABELS,
    CorpusBuilder,
    CorpusLookup,
    ModuleExports,
    decode_exports,
    encode_exports,
    is_valid_export_name,
    merge_exports,
    normalize_module_name,
    remove_modules,
)
from .core.errors import CorpusError, ParseError
from .core.pe_exports import parse_pe_exports
from .core.resolver import DEFAULT_MIN_VALUE, IGNORED_VALUES, Resolver
from .core.solver import identify
from .fileio import MAX_DIRECTORY_FILES, atomic_write, list_pe_files, read_capped

__all__ = [
    "register",
    "read_config",
    "Config",
    "CorpusManager",
    "CORPUS",
    "HashForgeTask",
    "user_corpus_path",
    "cmd_resolve_all",
    "cmd_resolve_function",
    "cmd_scan_tables",
    "cmd_identify",
    "cmd_add_exports",
    "cmd_import_folder",
    "cmd_export_database",
    "cmd_clear",
    "cmd_lookup_value",
    "cmd_corpus_summary",
    "cmd_remove_module",
    "cmd_clear_corpus",
    "COMMANDS",
    "SETTINGS",
    "EMPTY_CORPUS_MESSAGE",
]

_REGISTERED = False

GROUP = "hashforge"
TITLE = "HashForge"
MENU = "HashForge\\"
USER_CORPUS_NAME = "user_exports.json.gz"
MAX_USER_CORPUS_BYTES = 64 * 1024 * 1024
MAX_DATABASE_BYTES = 64 * 1024 * 1024
MAX_DLL_BYTES = 256 * 1024 * 1024
TABLE_WORD_SIZES = (4, 8)

_NOT_PERSISTED = ["SettingsProjectScope", "SettingsResourceScope"]


def _setting(title: str, kind: str, default: Any, description: str, **extra: Any) -> dict:
    props = {"title": title, "type": kind, "default": default, "description": description, "ignore": _NOT_PERSISTED}
    props.update(extra)
    return props


SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("hashforge.algorithms", _setting(
        "Algorithms", "array", list(algorithm_names()),
        "Built-in hash algorithms used to resolve constants and to scan for hash tables. "
        "An empty list enables all of them. Custom algorithms are always used.",
        sorted=False,
    )),
    ("hashforge.customAlgorithms", _setting(
        "Custom algorithms", "array", [],
        "Extra algorithms written in the HashForge DSL, one per entry as 'name: program', for example "
        "'mydjb2: init 5381; h = h * 33 + c;'. A name ending in _upper or _wide hashes the ASCII "
        "upper-cased or UTF-16LE form of the export name.",
        sorted=False,
    )),
    ("hashforge.xorKey", _setting(
        "XOR key", "string", "",
        "32-bit key XORed into every constant before it is looked up (0x-prefixed hex or decimal). "
        "Leave empty when the binary stores plain hashes.",
    )),
    ("hashforge.minValue", _setting(
        "Minimum constant value", "number", DEFAULT_MIN_VALUE,
        "Constants below this value are never treated as hashes.",
        minValue=0, maxValue=MASK32,
    )),
    ("hashforge.minTableRun", _setting(
        "Minimum table length", "number", 3,
        "Number of consecutive known hashes (with distinct values) that make up a hash table.",
        minValue=2, maxValue=1000,
    )),
    ("hashforge.extraDatabases", _setting(
        "Extra hash databases", "array", [],
        "Paths of hash database files (.json.gz, as written by 'Export hash database') that are "
        "loaded in addition to the user corpus. Built-in algorithms that 'Algorithms' leaves "
        "out are ignored in these files too.",
        sorted=False,
    )),
    ("hashforge.addComments", _setting(
        "Add comments", "boolean", True,
        "Write a comment at every resolved constant and hash-table entry.",
    )),
    ("hashforge.inlineRendering", _setting(
        "Inline rendering", "boolean", True,
        "Show resolved names next to constants in High Level IL and its language views. "
        "A change takes effect the next time a HashForge command runs or a database is opened.",
    )),
    ("hashforge.scanIL", _setting(
        "Scan IL constants", "boolean", True,
        "Also inspect Medium Level IL constants, which finds values that are built by more than one instruction.",
    )),
    ("hashforge.scanUnaligned", _setting(
        "Scan unaligned tables", "boolean", False,
        "'Scan data for hash tables' also looks for tables that start at an offset that is not a multiple "
        "of the word size (packed tables in shellcode). Scanning takes up to eight times longer.",
    )),
)


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Config:
    """A validated snapshot of the HashForge settings."""

    builtin: Tuple[str, ...] = tuple(algorithm_names())
    custom: Tuple[Algorithm, ...] = ()
    xor_key: int = 0
    min_value: int = DEFAULT_MIN_VALUE
    min_table_run: int = 3
    extra_databases: Tuple[str, ...] = ()
    add_comments: bool = True
    inline: bool = True
    scan_il: bool = True
    warnings: Tuple[str, ...] = ()
    scan_unaligned: bool = False

    @property
    def algorithms(self) -> List[Algorithm]:
        return [BUILTIN_ALGORITHMS[name] for name in self.builtin] + list(self.custom)

    def corpus_key(self) -> tuple:
        return (
            self.builtin,
            tuple((algorithm.name, algorithm.description) for algorithm in self.custom),
            self.extra_databases,
        )


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def read_config() -> Config:
    """Read and validate the settings; problems become warnings, never exceptions."""
    settings = Settings()
    warnings: List[str] = []

    def get(key: str, getter: str, default: Any) -> Any:
        try:
            if not settings.contains(key):
                return default
            return getattr(settings, getter)(key)
        except Exception as exc:  # pragma: no cover - defensive: settings backend failure
            warnings.append(f"could not read {key}: {exc}")
            return default

    builtin, unknown = select_algorithms(get("hashforge.algorithms", "get_string_list", []), algorithm_names())
    if unknown:
        warnings.append("unknown algorithms ignored: " + ", ".join(unknown))
    custom, errors = parse_custom_algorithms(
        get("hashforge.customAlgorithms", "get_string_list", []), reserved=set(algorithm_names())
    )
    warnings.extend(f"custom algorithm rejected: {error}" for error in errors)
    try:
        xor_key = parse_xor_key(get("hashforge.xorKey", "get_string", ""))
    except ParseError as exc:
        warnings.append(f"XOR key ignored: {exc}")
        xor_key = 0
    extra = tuple(
        path.strip() for path in get("hashforge.extraDatabases", "get_string_list", []) if isinstance(path, str) and path.strip()
    )
    return Config(
        builtin=tuple(builtin),
        custom=tuple(custom),
        xor_key=xor_key,
        min_value=_clamp(int(get("hashforge.minValue", "get_integer", DEFAULT_MIN_VALUE)), 0, MASK32),
        min_table_run=_clamp(int(get("hashforge.minTableRun", "get_integer", 3)), 2, 1000),
        extra_databases=extra,
        add_comments=bool(get("hashforge.addComments", "get_bool", True)),
        inline=bool(get("hashforge.inlineRendering", "get_bool", True)),
        scan_il=bool(get("hashforge.scanIL", "get_bool", True)),
        warnings=tuple(warnings),
        scan_unaligned=bool(get("hashforge.scanUnaligned", "get_bool", False)),
    )


# ---------------------------------------------------------------------------
# corpus management
# ---------------------------------------------------------------------------

def user_corpus_path() -> Optional[str]:
    """``<BN user directory>/hashforge/user_exports.json.gz`` (None without a user directory)."""
    try:
        directory = binaryninja.user_directory()
    except Exception:  # pragma: no cover - defensive
        directory = None
    if not directory:
        return None
    return os.path.join(directory, "hashforge", USER_CORPUS_NAME)


def _signature(path: Optional[str]) -> Optional[Tuple[str, int, int]]:
    if not path:
        return None
    try:
        info = os.stat(path)
    except OSError:
        return None
    return path, info.st_mtime_ns, info.st_size


def load_user_corpus(path: Optional[str]) -> List[ModuleExports]:
    """The user's export-name corpus (empty when the file does not exist)."""
    if not path or not os.path.isfile(path):
        return []
    return decode_exports(read_capped(path, MAX_USER_CORPUS_BYTES))


def save_user_corpus(path: str, modules: Sequence[ModuleExports]) -> None:
    atomic_write(path, encode_exports(modules))


class CorpusManager:
    """Builds the hash lookup for a configuration and caches it until inputs change.

    The cache lock guards only the cache: files are read and names hashed
    outside it, so a slow or blocked read never holds up :meth:`invalidate`.
    A separate build lock lets one build run at a time; a caller that misses
    the cache while another build runs waits for it (polling ``check`` so the
    wait can be cancelled) and then uses its result when the inputs match.
    """

    #: Seconds between two ``check()`` calls while waiting for another build.
    WAIT_POLL_SECONDS = 0.1

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._build_lock = threading.Lock()
        self._key: Optional[tuple] = None
        self._lookup: Optional[CorpusLookup] = None
        self._generation = 0

    def invalidate(self) -> None:
        with self._lock:
            self._key = None
            self._lookup = None
            self._generation += 1

    def _acquire_build_lock(self, check: Optional[Callable[[], None]]) -> None:
        if check is None:
            self._build_lock.acquire()
            return
        while not self._build_lock.acquire(timeout=self.WAIT_POLL_SECONDS):
            check()

    def lookup(
        self,
        config: Config,
        on_progress: Optional[Callable[[int, int], None]] = None,
        *,
        check: Optional[Callable[[], None]] = None,
    ) -> Tuple[CorpusLookup, List[str]]:
        """The cached or freshly built lookup for ``config`` and the warnings of a fresh build.

        ``on_progress(done, total)`` is called after each hashed algorithm and
        ``check()`` while hash databases are loaded or another build is awaited;
        either may raise to abort, and an aborted or failed build is not cached.
        """
        user_path = user_corpus_path()
        key = (
            config.corpus_key(),
            _signature(user_path),
            tuple(_signature(path) for path in config.extra_databases),
        )
        with self._lock:
            if self._lookup is not None and key == self._key:
                return self._lookup, []
        self._acquire_build_lock(check)
        try:
            with self._lock:
                if self._lookup is not None and key == self._key:  # built while this caller waited
                    return self._lookup, []
                generation = self._generation
            lookup, warnings = self._build(config, user_path, on_progress, check)
            with self._lock:
                if generation == self._generation:  # not invalidated while building
                    self._key = key
                    self._lookup = lookup
        finally:
            self._build_lock.release()
        return lookup, warnings

    @staticmethod
    def _build(
        config: Config,
        user_path: Optional[str],
        on_progress: Optional[Callable[[int, int], None]],
        check: Optional[Callable[[], None]] = None,
    ) -> Tuple[CorpusLookup, List[str]]:
        warnings: List[str] = []
        modules: List[ModuleExports] = []
        try:
            modules = load_user_corpus(user_path)
        except (ParseError, OSError) as exc:
            warnings.append(f"user corpus ignored: {exc}")
        algorithms = config.algorithms
        last = [0, len(algorithms)]

        def report(done: int, total: int) -> None:
            last[0], last[1] = done, total
            if on_progress is not None:
                on_progress(done, total)

        def poll() -> None:
            # polled while one algorithm hashes a large corpus: repeat the last report
            if on_progress is not None:
                on_progress(last[0], last[1])

        builder = CorpusBuilder(merge_exports(modules), algorithms, check=poll)
        try:
            lookup = builder.build_lookup(report)
        except CorpusError as exc:  # over the build budget: say why instead of failing the command
            warnings.append(f"user corpus not hashed: {exc}")
            lookup = CorpusLookup.empty()
        warnings.extend(
            f"{name}: {count} name(s) could not be hashed" for name, count in builder.hash_errors.items()
        )
        extras: List[CorpusLookup] = []
        for path in config.extra_databases:
            if check is not None:
                check()
            try:
                extras.append(CorpusLookup.from_bytes(read_capped(path, MAX_DATABASE_BYTES), check=check))
            except (ParseError, OSError) as exc:
                warnings.append(f"hash database {path} ignored: {exc}")
        if extras:
            # A database exported elsewhere may hold built-in algorithms that
            # hashforge.algorithms disables here; those stay disabled.
            disabled = set(BUILTIN_ALGORITHMS) - set(config.builtin)
            try:
                lookup = CorpusLookup.merge([lookup, *extras], exclude=disabled, check=check)
            except CorpusError as exc:
                warnings.append(f"hash databases ignored: {exc}")
        return lookup, warnings


CORPUS = CorpusManager()


# ---------------------------------------------------------------------------
# background tasks and UI helpers
# ---------------------------------------------------------------------------

class _Cancelled(Exception):
    pass


class HashForgeTask(BackgroundTaskThread):
    """Cancellable background task that logs failures instead of raising them."""

    def __init__(self, title: str, work: Callable[["HashForgeTask"], None]) -> None:
        super().__init__(f"HashForge: {title}", True)
        self.title = title
        self._work = work
        self.error: Optional[str] = None
        self.outcome: Any = None

    def report(self, message: str) -> None:
        self.progress = f"HashForge: {message}"

    def check(self, message: Optional[str] = None) -> None:
        """Update the progress text and abort if the user cancelled the task."""
        if message is not None:
            self.report(message)
        if self.cancelled:
            raise _Cancelled()

    def run(self) -> None:
        try:
            # hashforge.inlineRendering takes effect the next time any command runs
            adapter.INLINE.enabled = read_config().inline
            self.outcome = self._work(self)
        except _Cancelled:
            adapter.log("info", f"{self.title}: cancelled")
        except Exception:
            self.error = traceback.format_exc()
            adapter.log("error", f"{self.title} failed:\n{self.error}")


def _start(title: str, work: Callable[[HashForgeTask], Any]) -> HashForgeTask:
    task = HashForgeTask(title, work)
    task.start()
    return task


def _ui() -> bool:
    try:
        return bool(binaryninja.core_ui_enabled())
    except Exception:  # pragma: no cover - defensive
        return False


def _show(bv: Any, title: str, markdown: str) -> None:
    if _ui():
        bv.show_markdown_report(title, markdown, markdown)


def _error(message: str) -> None:
    adapter.log("error", message)
    if _ui():
        binaryninja.show_message_box(TITLE, message, MessageBoxButtonSet.OKButtonSet, MessageBoxIcon.ErrorIcon)


def _stored_state_error(exc: Exception) -> None:
    _error(
        f"The HashForge state stored in this database cannot be read ({exc}); nothing was changed. "
        "Run 'Clear HashForge annotations' to reset it, or update HashForge if a newer version wrote it."
    )


#: Reported when there is nothing to resolve against.  HashForge ships no export names:
#: the user builds the corpus from DLLs of their own system.
EMPTY_CORPUS_MESSAGE = (
    "HashForge has no hashed export names to resolve against. HashForge does not ship export names; "
    "add them from DLLs of your own system with 'Corpus > Import exports from DLL folder...' or "
    "'Corpus > Add exports of this binary', or list a hash database in the 'hashforge.extraDatabases' "
    "setting."
)


def _corpus_lookup(task: HashForgeTask, config: Config) -> Tuple[CorpusLookup, List[str]]:
    """``CORPUS.lookup`` with progress text and cancellation polling for ``task``."""
    return CORPUS.lookup(
        config,
        lambda done, total: task.check(f"hashing export names ({done}/{total} algorithms)"),
        check=lambda: task.check("loading hash databases"),
    )


def _resolver(task: HashForgeTask, config: Config) -> Optional[Resolver]:
    """The resolver for ``config``, or None (after reporting it) when the hash lookup is empty."""
    lookup, warnings = _corpus_lookup(task, config)
    for warning in (*config.warnings, *warnings):
        adapter.log("warn", warning)
    if not len(lookup):
        _error(EMPTY_CORPUS_MESSAGE)
        return None
    return Resolver(lookup, xor_key=config.xor_key, min_value=config.min_value)


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception:
            _error(f"{action.__name__} failed:\n{traceback.format_exc()}")
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    try:
        return bv is not None
    except Exception:  # pragma: no cover - defensive
        return False


def _valid_function(bv: Any, func: Any) -> bool:
    try:
        return bv is not None and func is not None
    except Exception:  # pragma: no cover - defensive
        return False


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def _resolve(bv: Any, functions_of: Callable[[], Sequence[Any]], title: str) -> HashForgeTask:
    def work(task: HashForgeTask) -> Optional[adapter.ResolveResult]:
        config = read_config()
        resolver = _resolver(task, config)
        if resolver is None:
            return None
        functions = list(functions_of())
        try:
            result = adapter.resolve_functions(
                bv,
                functions,
                resolver,
                adapter.ResolveOptions(add_comments=config.add_comments, use_il=config.scan_il, inline=config.inline),
                progress=lambda done, total: task.report(f"resolving constants ({done}/{total} functions)"),
                should_cancel=lambda: task.cancelled,
            )
        except adapter.StoredStateError as exc:
            _stored_state_error(exc)
            return None
        skipped = f", {result.skipped} function(s) skipped" if result.skipped else ""
        suffix = " (cancelled; partial results applied)" if result.cancelled else ""
        adapter.log(
            "info",
            f"resolved {len(result.resolved)} constant(s) in {result.functions} function(s), "
            f"{result.comments} comment(s) written{skipped}{suffix}",
        )
        counts = algorithm_counts(result.resolved)
        if counts:
            adapter.log("info", "constants per algorithm: " + ", ".join(f"{name} {count}" for name, count in counts))
        _show(bv, "HashForge: resolved constants", resolution_report("HashForge resolved constants", result.resolved))
        return result

    return _start(title, work)


def cmd_resolve_all(bv: Any) -> HashForgeTask:
    """Resolve hashed constants in every function of the view."""
    return _resolve(bv, lambda: bv.functions, "resolve API hashes")


def cmd_resolve_function(bv: Any, func: Any) -> HashForgeTask:
    """Resolve hashed constants in one function."""
    return _resolve(bv, lambda: [func], f"resolve API hashes in {func.name}")


def cmd_scan_tables(bv: Any) -> HashForgeTask:
    """Scan readable segments for tables of known hashes."""

    def work(task: HashForgeTask) -> Optional[adapter.ScanResult]:
        config = read_config()
        resolver = _resolver(task, config)
        if resolver is None:
            return None
        task.report("scanning for hash tables")
        try:
            result = adapter.scan_view(
                bv,
                resolver,
                min_run=config.min_table_run,
                word_sizes=TABLE_WORD_SIZES,
                add_comments=config.add_comments,
                inline=config.inline,
                should_cancel=lambda: task.cancelled,
                progress=lambda done, total: task.report(f"scanning for hash tables ({done * 100 // max(total, 1)}%)"),
                unaligned=config.scan_unaligned,
            )
        except adapter.StoredStateError as exc:
            _stored_state_error(exc)
            return None
        entries = sum(hit.count for _, hit in result.tables)
        suffix = " (cancelled)" if result.cancelled else ""
        at_least = "at least " if result.truncated else ""
        adapter.log("info", f"found {at_least}{len(result.tables)} hash table(s) with {entries} entries{suffix}")
        _show(bv, "HashForge: hash tables", table_report("HashForge hash tables", result.tables, result.truncated))
        return result

    return _start("scan for hash tables", work)


def _decode_input(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).decode("utf-8", "replace")
    return str(raw)


def cmd_identify(bv: Any) -> Optional[HashForgeTask]:
    """Ask for known ``name=hash`` samples and report which algorithm explains them."""
    text = _decode_input(
        binaryninja.get_text_line_input(
            "Known samples as name=0xHASH, separated by commas:", "HashForge: identify hash algorithm"
        )
    )
    if text is None or not text.strip():
        return None
    try:
        pairs = parse_pairs(text)
    except ParseError as exc:
        _error(f"Cannot parse samples: {exc}")
        return None

    def work(task: HashForgeTask) -> list:
        config = read_config()
        results = identify(pairs, config.algorithms)
        if results:
            adapter.log("info", "samples are explained by: " + "; ".join(result.describe() for result in results))
        else:
            adapter.log("info", "no algorithm explains the samples")
        _show(bv, "HashForge: algorithm identification", identify_report(pairs, results))
        return results

    return _start("identify hash algorithm", work)


#: Serialises read-merge-write of the user corpus between concurrent corpus commands.
_USER_CORPUS_LOCK = threading.Lock()


def _merge_into_user_corpus(modules: Sequence[ModuleExports]) -> Tuple[str, int]:
    with _USER_CORPUS_LOCK:
        path = user_corpus_path()
        if path is None:
            raise ParseError("Binary Ninja reported no user directory; cannot store the corpus")
        existing = load_user_corpus(path)
        before = sum(len(names) for _, names in existing)
        merged = merge_exports(existing, modules)
        save_user_corpus(path, merged)
        CORPUS.invalidate()
        return path, sum(len(names) for _, names in merged) - before


def cmd_add_exports(bv: Any) -> HashForgeTask:
    """Add the exported names of the current binary to the user corpus."""

    def work(task: HashForgeTask) -> int:
        task.report("collecting exports")
        names = adapter.export_names(bv)
        module = adapter.module_name(bv)
        if not names:
            adapter.log("warn", f"{module or 'this binary'} has no exported symbols")
            return 0
        try:
            path, added = _merge_into_user_corpus([(module, names)])
        except (ParseError, OSError) as exc:
            _error(f"Could not update the user corpus: {exc}")
            return 0
        adapter.log("info", f"added {added} new export name(s) of {module} to {path}")
        return added

    return _start("add exports to corpus", work)


def cmd_import_folder(bv: Any) -> Optional[HashForgeTask]:
    """Parse the export tables of every PE file in a folder and add them to the user corpus."""
    directory = binaryninja.get_directory_name_input("Folder with DLLs whose export names should be imported")
    if not directory:
        return None

    def work(task: HashForgeTask) -> int:
        files = list_pe_files(directory, MAX_DIRECTORY_FILES + 1)
        if len(files) > MAX_DIRECTORY_FILES:
            files = files[:MAX_DIRECTORY_FILES]
            adapter.log(
                "warn",
                f"{directory} holds more than {MAX_DIRECTORY_FILES} PE files; "
                f"only the first {MAX_DIRECTORY_FILES} (sorted by name) are read",
            )
        # Names are merged per module as each file is read, so only distinct
        # names stay in memory; reading stops once the corpus caps are reached.
        merged: Dict[str, set] = {}
        names_total = 0
        chars_total = 0
        failures: List[str] = []
        unreadable = 0  # export names the parser dropped (unmapped, unterminated, too long or not ASCII)
        for index, path in enumerate(files):
            if names_total > MAX_LABELS or chars_total > MAX_DECOMPRESSED_BYTES:
                adapter.log(
                    "warn",
                    f"stopped after {index} of {len(files)} file(s): the export names read so far already "
                    f"exceed the corpus limits ({MAX_LABELS} names, {MAX_DECOMPRESSED_BYTES} bytes)",
                )
                break
            task.check(f"reading export tables ({index + 1}/{len(files)})")
            name = os.path.basename(path)
            try:
                exports = parse_pe_exports(read_capped(path, MAX_DLL_BYTES), check=task.check)
            except (ParseError, OSError) as exc:
                failures.append(f"{name}: {exc}")
                continue
            unreadable += exports.skipped
            module = normalize_module_name(name)
            if module is None:
                continue
            bucket = merged.setdefault(module, set())
            for export in exports.names:
                if export not in bucket and is_valid_export_name(export):
                    bucket.add(export)
                    names_total += 1
                    chars_total += len(export) + len(module) + 4
        modules: List[ModuleExports] = [(module, sorted(names)) for module, names in sorted(merged.items()) if names]
        for failure in failures[:20]:
            adapter.log("debug", f"skipped {failure}")
        unread = f", {unreadable} export name(s) could not be read" if unreadable else ""
        if unreadable:
            adapter.log("warn", f"{unreadable} export name(s) could not be read and were left out of the corpus")
        if not modules:
            adapter.log("warn", f"no export names found in {len(files)} file(s) under {directory}")
            return 0
        try:
            path, added = _merge_into_user_corpus(modules)
        except (ParseError, OSError) as exc:
            _error(f"Could not update the user corpus: {exc}")
            return 0
        adapter.log(
            "info",
            f"imported {added} new export name(s) from {len(modules)} module(s) into {path} "
            f"({len(failures)} file(s) skipped{unread})",
        )
        return added

    return _start("import exports from folder", work)


def cmd_export_database(bv: Any) -> Optional[HashForgeTask]:
    """Write the current hash lookup (all enabled algorithms) to a .json.gz file."""
    path = binaryninja.get_save_filename_input(
        "Export HashForge hash database", "*.json.gz", "hashforge-hashdb.json.gz"
    )
    if not path:
        return None

    def work(task: HashForgeTask) -> int:
        config = read_config()
        lookup, warnings = _corpus_lookup(task, config)
        for warning in (*config.warnings, *warnings):
            adapter.log("warn", warning)
        if not len(lookup):
            _error(EMPTY_CORPUS_MESSAGE)
            return 0
        task.check("writing hash database")
        try:
            atomic_write(path, lookup.to_bytes())
        except (ParseError, OSError) as exc:
            _error(f"Could not write the hash database: {exc}")
            return 0
        adapter.log("info", f"wrote {len(lookup)} hash entries for {len(lookup.algorithms)} algorithm(s) to {path}")
        return len(lookup)

    return _start("export hash database", work)


def cmd_clear(bv: Any) -> HashForgeTask:
    """Remove HashForge comments and stored state from the view."""

    def work(task: HashForgeTask) -> int:
        changed = adapter.clear_annotations(
            bv,
            should_cancel=lambda: task.cancelled,
            progress=lambda done, total: task.report(f"clearing annotations ({done}/{total})"),
        )
        suffix = " (cancelled; run the command again to finish)" if task.cancelled else ""
        adapter.log("info", f"removed HashForge lines from {changed} comment(s){suffix}")
        return changed

    return _start("clear annotations", work)


def cmd_lookup_value(bv: Any) -> Optional[HashForgeTask]:
    """Ask for a constant and report every name and algorithm it resolves to (no match cap)."""
    text = _decode_input(
        binaryninja.get_text_line_input(
            "Constant to look up (0x-prefixed hex or decimal):", "HashForge: look up hash value"
        )
    )
    if text is None or not text.strip():
        return None
    try:
        value = parse_u32(text, "constant")
    except ParseError as exc:
        _error(f"Cannot parse the constant: {exc}")
        return None

    def work(task: HashForgeTask) -> Optional[List[Tuple[str, str]]]:
        config = read_config()
        resolver = _resolver(task, config)
        if resolver is None:
            return None
        # the same policy as resolving (enabled algorithms, XOR key, minimum value), without the match cap
        enabled = set(resolver.algorithms)
        order = {name: index for index, name in enumerate(resolver.algorithms)}
        known = [item for item in resolver.lookup.matches(value ^ config.xor_key) if item[0] in enabled]
        known.sort(key=lambda item: order[item[0]])
        filtered = ""
        found: List[Tuple[str, str]] = known
        if known and not resolver.resolve(value):  # the minimum value or an ignored sentinel value filters it
            filtered = (
                f"0x{value:08x} is an ignored sentinel value" if value in IGNORED_VALUES
                else f"0x{value:08x} is below the minimum value 0x{resolver.min_value:08x}"
            )
            found = []
        listed = ", ".join(f"{label} ({algorithm})" for algorithm, label in known[:20]) + (", ..." if len(known) > 20 else "")
        if filtered:
            adapter.log("info", f"0x{value:08x}: {len(known)} match(es) filtered out ({filtered}): " + listed)
        elif found:
            adapter.log("info", f"0x{value:08x}: {len(found)} match(es): " + listed)
        else:
            adapter.log("info", f"0x{value:08x} is not a known hash")
        _show(bv, "HashForge: hash lookup", lookup_report(value, known, config.xor_key, filtered))
        return found

    return _start("look up hash value", work)


def cmd_corpus_summary(bv: Any) -> HashForgeTask:
    """Report the modules of the user corpus and their export-name counts."""

    def work(task: HashForgeTask) -> Optional[List[ModuleExports]]:
        path = user_corpus_path()
        try:
            with _USER_CORPUS_LOCK:
                modules = load_user_corpus(path)
        except (ParseError, OSError) as exc:
            _error(f"Could not read the user corpus: {exc}")
            return None
        names = sum(len(exports) for _, exports in modules)
        adapter.log("info", f"user corpus {path or '(no user directory)'}: {len(modules)} module(s), {names} export name(s)")
        _show(bv, "HashForge: user corpus", corpus_report(modules, path or ""))
        return modules

    return _start("show corpus summary", work)


def _rewrite_user_corpus(change: Callable[[List[ModuleExports]], List[ModuleExports]]) -> Tuple[str, int]:
    """Apply ``change`` to the stored user corpus; returns the path and the export names removed."""
    with _USER_CORPUS_LOCK:
        path = user_corpus_path()
        if path is None:
            raise ParseError("Binary Ninja reported no user directory; there is no user corpus")
        existing = load_user_corpus(path)
        before = sum(len(names) for _, names in existing)
        changed = change(existing)
        if changed is not existing and os.path.isfile(path):  # an unchanged or missing corpus is not written
            save_user_corpus(path, changed)
        CORPUS.invalidate()
        return path, before - sum(len(names) for _, names in changed)


def cmd_remove_module(bv: Any) -> Optional[HashForgeTask]:
    """Remove one module (by file name) and its export names from the user corpus."""
    text = _decode_input(
        binaryninja.get_text_line_input("Module to remove from the user corpus (e.g. kernel32.dll):", "HashForge: remove module")
    )
    if text is None or not text.strip():
        return None
    module = normalize_module_name(text)
    if module is None:
        _error(f"Invalid module name: {text.strip()[:80]!r}")
        return None

    def work(task: HashForgeTask) -> int:
        removed: List[str] = []

        def change(modules: List[ModuleExports]) -> List[ModuleExports]:
            kept, gone = remove_modules(modules, [module])
            removed.extend(gone)
            return kept if gone else modules

        try:
            path, names = _rewrite_user_corpus(change)
        except (ParseError, OSError) as exc:
            _error(f"Could not update the user corpus: {exc}")
            return 0
        if not removed:
            adapter.log("warn", f"{module} is not in the user corpus")
            return 0
        adapter.log("info", f"removed {module} ({names} export name(s)) from {path}")
        return names

    return _start("remove module from corpus", work)


def cmd_clear_corpus(bv: Any) -> Optional[HashForgeTask]:
    """After a confirmation, remove every module and export name from the user corpus."""
    answer = binaryninja.show_message_box(
        TITLE,
        "Remove every module and export name from the HashForge user corpus? "
        "Hash databases listed in 'hashforge.extraDatabases' are not changed.",
        MessageBoxButtonSet.YesNoButtonSet,
        MessageBoxIcon.QuestionIcon,
    )
    if answer != MessageBoxButtonResult.YesButton:
        return None

    def work(task: HashForgeTask) -> int:
        try:
            path, names = _rewrite_user_corpus(lambda modules: [])
        except (ParseError, OSError) as exc:
            _error(f"Could not clear the user corpus: {exc}")
            return 0
        adapter.log("info", f"cleared the user corpus {path} ({names} export name(s) removed)")
        return names

    return _start("clear corpus", work)


COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("view", MENU + "Resolve API hashes in all functions",
     "Resolve hashed API constants in every function and annotate them", cmd_resolve_all, _valid_view),
    ("function", MENU + "Resolve API hashes in current function",
     "Resolve hashed API constants in the current function", cmd_resolve_function, _valid_function),
    ("view", MENU + "Scan data for hash tables",
     "Find tables of known API hashes in readable segments", cmd_scan_tables, _valid_view),
    ("view", MENU + "Identify hash algorithm...",
     "Find the algorithm (and XOR/additive key) behind known name=hash samples", cmd_identify, _valid_view),
    ("view", MENU + "Look up hash value...",
     "List every name and algorithm a constant resolves to", cmd_lookup_value, _valid_view),
    ("view", MENU + "Corpus\\Add exports of this binary",
     "Add this binary's exported names to the user corpus", cmd_add_exports, _valid_view),
    ("view", MENU + "Corpus\\Import exports from DLL folder...",
     "Add the exported names of every PE file in a folder to the user corpus", cmd_import_folder, _valid_view),
    ("view", MENU + "Corpus\\Export hash database...",
     "Write the hash lookup for the enabled algorithms to a .json.gz file", cmd_export_database, _valid_view),
    ("view", MENU + "Corpus\\Show corpus summary",
     "List the modules of the user corpus and their export-name counts", cmd_corpus_summary, _valid_view),
    ("view", MENU + "Corpus\\Remove module...",
     "Remove one module and its export names from the user corpus", cmd_remove_module, _valid_view),
    ("view", MENU + "Corpus\\Clear corpus...",
     "Remove every module and export name from the user corpus", cmd_clear_corpus, _valid_view),
    ("view", MENU + "Clear HashForge annotations",
     "Remove HashForge comment lines and stored state from this binary", cmd_clear, _valid_view),
)


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def _on_view_ready(bv: Any) -> None:
    try:
        inline = read_config().inline
        adapter.INLINE.enabled = inline
        adapter.restore_inline(bv, inline)
    except Exception as exc:
        adapter.log("warn", f"could not restore inline labels: {exc}")


def _register_settings() -> None:
    settings = Settings()
    settings.register_group(GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)):
            adapter.log("warn", f"could not register setting {key}")


def _register_commands() -> None:
    registrars = {"view": PluginCommand.register, "function": PluginCommand.register_for_function}
    for kind, name, description, action, is_valid in COMMANDS:
        registrars[kind](name, description, _safe(action), is_valid)


def register() -> bool:
    """Register settings, commands, the inline renderer and view events (once)."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    _register_commands()
    try:
        adapter.register_renderer()
    except Exception as exc:
        adapter.log("warn", f"inline rendering unavailable: {exc}")
    adapter.INLINE.enabled = read_config().inline
    BinaryViewType.add_binaryview_initial_analysis_completion_event(_on_view_ready)
    return True

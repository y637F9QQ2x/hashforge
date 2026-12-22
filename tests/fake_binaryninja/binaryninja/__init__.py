"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names HashForge touches exist here, written for these tests.  Their
names, parameter names and enum values follow the public interface of the
Binary Ninja 6.0 Python API (MIT License, Copyright (c) Vector 35 Inc.), so the
plugin can run against the stub; ``tests/test_api_conformance.py`` checks them
against a local installation when one is available.  No implementation code
from that API is used.  State that tests inspect (registered commands, log
lines, reports, prompts) is recorded on module-level lists/classes; call
:func:`_reset` between tests.
"""

from __future__ import annotations

import contextlib
import enum
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

__version__ = "6.0.0-fake"

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

LOG: List[Tuple[str, str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


# ---------------------------------------------------------------------------
# enums (member values as published in the API's enums module)
# ---------------------------------------------------------------------------


class InstructionTextTokenType(enum.IntEnum):
    TextToken = 0
    InstructionToken = 1
    OperandSeparatorToken = 2
    RegisterToken = 3
    IntegerToken = 4
    PossibleAddressToken = 5
    BeginMemoryOperandToken = 6
    EndMemoryOperandToken = 7
    FloatingPointToken = 8
    AnnotationToken = 9
    CodeRelativeAddressToken = 10
    CommentToken = 29


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------


@dataclass
class InstructionTextToken:
    type: Any
    text: str
    value: int = 0
    size: int = 0
    operand: int = 0xFFFFFFFF
    context: int = 0
    address: int = 0
    confidence: int = 255
    typeNames: List[str] = field(default_factory=list)
    width: int = 0
    il_expr_index: int = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# environment
# ---------------------------------------------------------------------------

UI_ENABLED = False
USER_DIRECTORY: Optional[str] = None


def core_ui_enabled() -> bool:
    return UI_ENABLED


def user_directory() -> Optional[str]:
    return USER_DIRECTORY


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
    "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional",
    "hidden", "requiresRestart", "uiSelectionAction", "quickSettingsGroup",
}
_SCOPES = {"SettingsDefaultScope", "SettingsUserScope", "SettingsProjectScope", "SettingsResourceScope"}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema."""

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        group = key.split(".", 1)[0]
        if "." not in key or group not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "default" in props and props["default"] is not None:
            expected = _SETTING_TYPES[props["type"]]
            default = props["default"]
            if isinstance(default, bool) and props["type"] != "boolean":
                return "default has the wrong type"
            if not isinstance(default, expected):
                return "default has the wrong type"
            if props["type"] == "array" and not all(isinstance(item, str) for item in default):
                return "array defaults must be strings"
        for scope in props.get("ignore", []):
            if scope not in _SCOPES:
                return f"bad ignore scope {scope}"
        if props.get("hidden") and "ignore" not in props:
            return "hidden requires ignore"
        return None

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key) or False)

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key) or 0.0)

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key) or 0)

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        value = self._get(key)
        return list(value) if isinstance(value, list) else []

    def get_json(self, key: str, resource: Any = None) -> str:
        return json.dumps(self._get(key))

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value))

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value))

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value))

    def set_string_list(self, key: str, value: List[str], resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value))

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []


# ---------------------------------------------------------------------------
# plugin commands and background tasks
# ---------------------------------------------------------------------------


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any], is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any], is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False
        self.progress_history: List[str] = []

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)
        limit = BackgroundTaskThread.auto_cancel_after
        if limit is not None and len(self.progress_history) >= limit:
            self._cancelled = True

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """Runs ``run()`` synchronously inside ``start()``."""

    started: List["BackgroundTaskThread"] = []
    auto_cancel_after: Optional[int] = None

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# ---------------------------------------------------------------------------
# interaction (scripted answers)
# ---------------------------------------------------------------------------

RESPONSES: Dict[str, List[Any]] = {}
PROMPTS: List[Tuple[str, str]] = []
MESSAGES: List[Tuple[str, str, Any]] = []
REPORTS: List[Tuple[str, str, str]] = []


def queue_response(kind: str, value: Any) -> None:
    RESPONSES.setdefault(kind, []).append(value)


def _answer(kind: str, prompt: str) -> Any:
    PROMPTS.append((kind, prompt))
    queue = RESPONSES.get(kind)
    return queue.pop(0) if queue else None


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    # The real API returns the raw ``c_char_p`` value, i.e. bytes.
    return _answer("text_line", prompt)


def get_directory_name_input(prompt: str, default_name: str = "") -> Optional[str]:
    return _answer("directory", prompt)


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("open_filename", prompt)


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("save_filename", prompt)


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    MESSAGES.append((title, text, icon))
    queue = RESPONSES.get("message_box")  # tests queue a button result, e.g. YesButton
    return queue.pop(0) if queue else MessageBoxButtonResult.OKButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


# ---------------------------------------------------------------------------
# types
# ---------------------------------------------------------------------------


class Type:
    def __init__(self, width: int = 4) -> None:
        self._width = width

    @property
    def width(self) -> int:
        return self._width


class IntegerType(Type):
    def __init__(self, width: int = 4, signed: bool = False) -> None:
        super().__init__(width)
        self.signed = signed


class CharType(IntegerType):
    def __init__(self) -> None:
        super().__init__(1, True)


class EnumerationType(IntegerType):
    pass


class PointerType(Type):
    pass


class BoolType(Type):
    def __init__(self) -> None:
        super().__init__(1)


# ---------------------------------------------------------------------------
# IL
# ---------------------------------------------------------------------------


class Constant:
    """Base class of constant IL instructions (binaryninja.commonil.Constant)."""


class MediumLevelILInstruction:
    def __init__(self, address: int = 0, operands: Tuple[Any, ...] = ()) -> None:
        self.address = address
        self.operands = list(operands)

    def traverse(self, cb: Callable[..., Any], *args: Any, **kwargs: Any) -> Iterator[Any]:
        """Yield every non-None ``cb(node, *args, **kwargs)``, visiting a node before its operands.

        This matches the documented behaviour of the real method (a depth-first walk over the
        expression tree); an operand list is walked only when it holds expressions only.
        """
        pending: List[MediumLevelILInstruction] = [self]
        while pending:
            node = pending.pop()
            outcome = cb(node, *args, **kwargs)
            if outcome is not None:
                yield outcome
            children: List[MediumLevelILInstruction] = []
            for operand in node.operands:
                if isinstance(operand, MediumLevelILInstruction):
                    children.append(operand)
                elif isinstance(operand, list) and all(isinstance(entry, MediumLevelILInstruction) for entry in operand):
                    children.extend(operand)
            pending.extend(reversed(children))


class MediumLevelILConstBase(MediumLevelILInstruction, Constant):
    def __init__(self, constant: Any, address: int = 0) -> None:
        super().__init__(address)
        self._constant = constant

    @property
    def constant(self) -> Any:
        return self._constant


class MediumLevelILConst(MediumLevelILConstBase):
    pass


class MediumLevelILConstPtr(MediumLevelILConstBase):
    pass


class MediumLevelILFloatConst(MediumLevelILConstBase):
    pass


class MediumLevelILFunction:
    def __init__(self, instructions: List[MediumLevelILInstruction]) -> None:
        self._instructions = list(instructions)

    @property
    def instructions(self) -> Iterator[MediumLevelILInstruction]:
        yield from self._instructions


class HighLevelILFunction:
    def __init__(self, source_function: "Function") -> None:
        self.source_function = source_function

    @property
    def view(self) -> "BinaryView":
        return self.source_function.view


class HighLevelILInstruction:
    def __init__(self, function: HighLevelILFunction, address: int = 0, expr_index: int = 0) -> None:
        self.function = function
        self.address = address
        self.expr_index = expr_index


class HighLevelILTokenEmitter:
    def __init__(self) -> None:
        self.tokens: List[InstructionTextToken] = []

    def append(self, tokens: Any) -> None:
        if not isinstance(tokens, list):
            tokens = [tokens]
        self.tokens.extend(tokens)

    def append_integer_text_token(self, instr: HighLevelILInstruction, value: int, size: int) -> None:
        self.tokens.append(InstructionTextToken(InstructionTextTokenType.IntegerToken, hex(value), value, size))


# ---------------------------------------------------------------------------
# constant renderers
# ---------------------------------------------------------------------------


class ConstantRenderer:
    _registered_renderers: List["ConstantRenderer"] = []
    renderer_name: Optional[str] = None

    def __init__(self, handle: Any = None) -> None:
        pass

    def register(self) -> None:
        if self.__class__.renderer_name is None:
            raise ValueError("Renderer name is missing")
        ConstantRenderer._registered_renderers.append(self)

    def is_valid_for_type(self, func: Any, type: Any) -> bool:
        return True

    def render_constant(self, instr: Any, type: Any, val: int, tokens: Any, settings: Any, precedence: Any) -> bool:
        return False

    def render_constant_pointer(self, instr: Any, type: Any, val: int, tokens: Any, settings: Any,
                                symbol_display: Any, precedence: Any) -> bool:
        return False


# ---------------------------------------------------------------------------
# symbols, functions, binary views
# ---------------------------------------------------------------------------


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, address: int, name: str, raw_name: Optional[str] = None,
                 binding: SymbolBinding = SymbolBinding.GlobalBinding) -> None:
        self._type = sym_type
        self._address = address
        self._name = name
        self._raw_name = raw_name if raw_name is not None else name
        self._binding = binding

    @property
    def type(self) -> SymbolType:
        return self._type

    @property
    def binding(self) -> SymbolBinding:
        return self._binding

    @property
    def name(self) -> str:
        return self._name

    @property
    def short_name(self) -> str:
        return self._name

    @property
    def full_name(self) -> str:
        return self._name

    @property
    def raw_name(self) -> str:
        return self._raw_name

    @property
    def address(self) -> int:
        return self._address


Symbol = CoreSymbol


class FileMetadata:
    def __init__(self, filename: str = "sample.bin", session_id: int = 1, original_filename: Optional[str] = None) -> None:
        self.filename = filename
        self.original_filename = original_filename if original_filename is not None else filename
        self._session_id = session_id

    @property
    def session_id(self) -> int:
        return self._session_id


class Segment:
    def __init__(self, start: int, length: int, readable: bool = True, writable: bool = False,
                 executable: bool = False) -> None:
        self._start = start
        self._length = length
        self._readable = readable
        self._writable = writable
        self._executable = executable

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def readable(self) -> bool:
        return self._readable

    @property
    def writable(self) -> bool:
        return self._writable

    @property
    def executable(self) -> bool:
        return self._executable

    @property
    def data_length(self) -> int:
        return self._length

    @property
    def data_offset(self) -> int:
        return 0


class Function:
    def __init__(self, view: "BinaryView", start: int, name: str,
                 instructions: Optional[List[Tuple[List[InstructionTextToken], int]]] = None,
                 mlil: Any = None) -> None:
        self._view = view
        self._start = start
        self._name = name
        self._instructions = list(instructions or [])
        self._mlil = mlil
        self.comments: Dict[int, str] = {}

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        return self._name

    @property
    def arch(self) -> Any:
        return self._view.arch

    @property
    def instructions(self) -> Iterator[Tuple[List[InstructionTextToken], int]]:
        for tokens, address in self._instructions:
            yield tokens, address

    @property
    def mlil(self) -> Any:
        if isinstance(self._mlil, Exception):
            raise self._mlil
        return self._mlil

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)


class BinaryView:
    """``bytearray``-backed view (the spec's FakeBinaryView)."""

    def __init__(self, data: bytes = b"", start: int = 0, filename: str = "sample.bin", session_id: int = 1,
                 address_size: int = 4, segments: Optional[List[Segment]] = None,
                 original_filename: Optional[str] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self._file = FileMetadata(filename, session_id, original_filename)
        self._address_size = address_size
        self._segments = segments if segments is not None else ([Segment(start, len(data))] if data else [])
        self._functions: List[Function] = []
        self._symbols: List[CoreSymbol] = []
        self.comments: Dict[int, str] = {}
        self.metadata: Dict[str, Any] = {}
        self.transactions = 0
        self.reports: List[Tuple[str, str, str]] = []
        self.arch = None

    @property
    def file(self) -> FileMetadata:
        return self._file

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    @property
    def address_size(self) -> int:
        return self._address_size

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    @property
    def functions(self) -> List[Function]:
        return list(self._functions)

    def read(self, addr: int, length: int) -> bytes:
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data) or length <= 0:
            return b""
        return bytes(self._data[offset:offset + length])

    def write(self, addr: int, data: bytes) -> int:
        offset = addr - self._start
        self._data[offset:offset + len(data)] = data
        return len(data)

    def add_function(self, start: int, name: str, instructions: Optional[List[Tuple[List[InstructionTextToken], int]]] = None,
                     mlil: Any = None) -> Function:
        func = Function(self, start, name, instructions, mlil)
        self._functions.append(func)
        return func

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        for func in self._functions:
            if func.start == addr:
                return func
        return None

    def add_symbol(self, symbol: CoreSymbol) -> None:
        self._symbols.append(symbol)

    def get_symbols_of_type(self, sym_type: SymbolType, start: Optional[int] = None, length: Optional[int] = None,
                            namespace: Any = None) -> List[CoreSymbol]:
        return [symbol for symbol in self._symbols if symbol.type == sym_type]

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        self.metadata[key] = md

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return self.metadata[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        self.transactions += 1
        yield

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        self.reports.append((title, contents, contents))


FakeBinaryView = BinaryView


class BinaryViewType:
    initial_analysis_callbacks: List[Callable[[BinaryView], None]] = []
    finalized_callbacks: List[Callable[[BinaryView], None]] = []

    @staticmethod
    def add_binaryview_initial_analysis_completion_event(callback: Callable[[BinaryView], None]) -> None:
        BinaryViewType.initial_analysis_callbacks.append(callback)

    @staticmethod
    def add_binaryview_finalized_event(callback: Callable[[BinaryView], None]) -> None:
        BinaryViewType.finalized_callbacks.append(callback)


# ---------------------------------------------------------------------------
# test helpers
# ---------------------------------------------------------------------------


def _reset() -> None:
    """Forget everything recorded so far (registrations, logs, prompts)."""
    global UI_ENABLED, USER_DIRECTORY
    LOG.clear()
    RESPONSES.clear()
    PROMPTS.clear()
    MESSAGES.clear()
    REPORTS.clear()
    Settings._reset()
    PluginCommand._reset()
    ConstantRenderer._registered_renderers = []
    BackgroundTaskThread.started = []
    BackgroundTaskThread.auto_cancel_after = None
    BinaryViewType.initial_analysis_callbacks = []
    BinaryViewType.finalized_callbacks = []
    UI_ENABLED = False
    USER_DIRECTORY = None

"""Check the Binary Ninja API surface HashForge uses against a real installation.

The real ``binaryninja`` package cannot be imported without a licensed core,
so its Python sources are parsed with ``ast`` instead.  The module is skipped
when no installation is found; set ``BN_INSTALL_DIR`` to point at one.
"""

from __future__ import annotations

import ast
import enum
import inspect
import os
import sys

import binaryninja as fake
import pytest


def _candidates():
    env = os.environ.get("BN_INSTALL_DIR")
    if env:
        yield env
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja")
    yield r"C:\Program Files\Vector35\BinaryNinja"
    yield "/Applications/Binary Ninja.app/Contents/Resources"
    yield os.path.expanduser("~/binaryninja")
    yield "/opt/binaryninja"


def _api_dir():
    for base in _candidates():
        path = os.path.join(base, "python", "binaryninja")
        if os.path.isfile(os.path.join(path, "__init__.py")) and os.path.isfile(os.path.join(path, "constantrenderer.py")):
            return path
    return None


API = _api_dir()
if API is None:
    pytest.skip("no Binary Ninja installation found (set BN_INSTALL_DIR)", allow_module_level=True)

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def find_class(module, name):
    for node in tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}: class {name} not found")


def member(module, class_name, name):
    container = find_class(module, class_name).body if class_name else tree(module).body
    for node in container:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return node
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node
    raise AssertionError(f"{module}: {class_name or '<module>'}.{name} not found")


def parameters(function):
    args = function.args
    names = [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]
    return [name for name in names if name not in ("self", "cls")]


# (module, class or None, member, expected leading parameters or None for attributes)
SIGNATURES = [
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_function", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTaskThread", "start", []),
    ("plugin.py", "BackgroundTask", "progress", None),
    ("plugin.py", "BackgroundTask", "cancelled", None),
    ("plugin.py", "BackgroundTask", "can_cancel", None),
    ("plugin.py", "BackgroundTask", "finish", []),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key", "resource"]),
    ("settings.py", "Settings", "get_integer", ["key", "resource"]),
    ("settings.py", "Settings", "get_string", ["key", "resource"]),
    ("settings.py", "Settings", "get_string_list", ["key", "resource"]),
    ("constantrenderer.py", "ConstantRenderer", "register", []),
    ("constantrenderer.py", "ConstantRenderer", "renderer_name", None),
    ("constantrenderer.py", "ConstantRenderer", "is_valid_for_type", ["func", "type"]),
    ("constantrenderer.py", "ConstantRenderer", "render_constant",
     ["instr", "type", "val", "tokens", "settings", "precedence"]),
    ("languagerepresentation.py", "HighLevelILTokenEmitter", "append", ["tokens"]),
    ("languagerepresentation.py", "HighLevelILTokenEmitter", "append_integer_text_token", ["instr", "value", "size"]),
    ("highlevelil.py", "HighLevelILInstruction", "function", None),
    ("highlevelil.py", "HighLevelILFunction", "view", []),
    ("binaryview.py", "BinaryView", "read", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "get_comment_at", ["addr"]),
    ("binaryview.py", "BinaryView", "set_comment_at", ["addr", "comment"]),
    ("binaryview.py", "BinaryView", "query_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "store_metadata", ["key", "md"]),
    ("binaryview.py", "BinaryView", "remove_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "undoable_transaction", []),
    ("binaryview.py", "BinaryView", "get_function_at", ["addr", "plat"]),
    ("binaryview.py", "BinaryView", "get_symbols_of_type", ["sym_type", "start", "length", "namespace"]),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("binaryview.py", "BinaryView", "segments", []),
    ("binaryview.py", "BinaryView", "functions", []),
    ("binaryview.py", "BinaryView", "file", []),
    ("binaryview.py", "BinaryViewType", "add_binaryview_initial_analysis_completion_event", ["callback"]),
    ("binaryview.py", "Segment", "readable", []),
    ("binaryview.py", "Segment", "start", []),
    ("binaryview.py", "Segment", "length", []),
    ("function.py", "Function", "instructions", []),
    ("function.py", "Function", "mlil", []),
    ("function.py", "Function", "start", []),
    ("function.py", "Function", "name", []),
    ("function.py", "Function", "view", []),
    ("function.py", "Function", "get_comment_at", ["addr"]),
    ("function.py", "Function", "set_comment_at", ["addr", "comment"]),
    ("mediumlevelil.py", "MediumLevelILFunction", "instructions", []),
    ("mediumlevelil.py", "MediumLevelILInstruction", "traverse", ["cb"]),
    ("mediumlevelil.py", "MediumLevelILConst", "constant", []),
    ("mediumlevelil.py", "MediumLevelILConstPtr", "constant", []),
    ("filemetadata.py", "FileMetadata", "session_id", []),
    ("filemetadata.py", "FileMetadata", "filename", []),
    ("filemetadata.py", "FileMetadata", "original_filename", []),
    ("types.py", "CoreSymbol", "raw_name", []),
    ("types.py", "CoreSymbol", "binding", []),
    ("types.py", "Type", "width", []),
    ("architecture.py", "InstructionTextToken", "type", None),
    ("architecture.py", "InstructionTextToken", "text", None),
    ("architecture.py", "InstructionTextToken", "value", None),
    ("architecture.py", "InstructionTextToken", "size", None),
    ("architecture.py", "InstructionTextToken", "operand", None),
    ("interaction.py", None, "get_text_line_input", ["prompt", "title"]),
    ("interaction.py", None, "get_directory_name_input", ["prompt", "default_name"]),
    ("interaction.py", None, "get_save_filename_input", ["prompt", "ext", "default_name"]),
    ("interaction.py", None, "show_message_box", ["title", "text", "buttons", "icon"]),
    ("__init__.py", None, "user_directory", []),
    ("__init__.py", None, "core_ui_enabled", []),
    ("log.py", None, "log_debug", ["text", "logger"]),
    ("log.py", None, "log_info", ["text", "logger"]),
    ("log.py", None, "log_warn", ["text", "logger"]),
    ("log.py", None, "log_error", ["text", "logger"]),
]


@pytest.mark.parametrize("module, class_name, name, expected", SIGNATURES, ids=lambda v: str(v))
def test_real_api_signature(module, class_name, name, expected):
    node = member(module, class_name, name)
    if expected is None:
        return
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)), name
    assert parameters(node)[: len(expected)] == expected


@pytest.mark.parametrize("module, class_name, name, expected", [s for s in SIGNATURES if s[3]], ids=lambda v: str(v))
def test_fake_matches_real_signature(module, class_name, name, expected):
    owner = getattr(fake, class_name) if class_name else fake
    if class_name == "BackgroundTaskThread" and name == "__init__":
        target = fake.BackgroundTaskThread.__init__
    else:
        target = getattr(owner, name)
    target = getattr(target, "fget", target)
    names = [p for p in inspect.signature(target).parameters if p not in ("self", "cls")]
    assert names[: len(expected)] == expected


def _enum_values(module, class_name):
    values = {}
    for node in find_class(module, class_name).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value.value
    return values


@pytest.mark.parametrize(
    "name",
    ["InstructionTextTokenType", "SymbolType", "SymbolBinding", "MessageBoxButtonSet", "MessageBoxIcon",
     "MessageBoxButtonResult", "SegmentFlag", "SettingsScope"],
)
def test_fake_enum_values_match(name):
    real = _enum_values("enums.py", name)
    for member_ in getattr(fake, name):
        assert real.get(member_.name) == member_.value, (name, member_.name)


def _star_exports():
    """Names importable as ``binaryninja.<name>`` (star imports and explicit imports in __init__)."""
    init = tree("__init__.py")
    names = {node.name for node in init.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    for node in init.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if any(alias.name == "*" for alias in node.names):
                module_tree = tree(f"{node.module}.py")
                declared = None
                for item in module_tree.body:
                    if isinstance(item, ast.Assign) and any(getattr(t, "id", None) == "__all__" for t in item.targets):
                        declared = {elt.value for elt in item.value.elts}
                for item in module_tree.body:
                    found = set()
                    if isinstance(item, (ast.FunctionDef, ast.ClassDef)):
                        found = {item.name}
                    elif isinstance(item, ast.ImportFrom):
                        found = {alias.asname or alias.name for alias in item.names}
                    elif isinstance(item, ast.Assign):
                        found = {t.id for t in item.targets if isinstance(t, ast.Name)}
                    names |= {n for n in found if not n.startswith("_") and (declared is None or n in declared)}
            else:
                names |= {alias.asname or alias.name for alias in node.names}
    return names


def test_top_level_names_used_by_the_plugin_exist():
    exported = _star_exports()
    used = {
        "BackgroundTaskThread", "BinaryViewType", "ConstantRenderer", "EnumerationType", "InstructionTextToken",
        "InstructionTextTokenType", "IntegerType", "MediumLevelILConst", "MediumLevelILConstPtr",
        "MessageBoxButtonSet", "MessageBoxIcon", "PluginCommand", "Settings", "SymbolBinding", "SymbolType",
        "core_ui_enabled", "get_directory_name_input", "get_save_filename_input", "get_text_line_input",
        "log_debug", "log_error", "log_info", "log_warn", "show_message_box", "user_directory",
    }
    assert used <= exported, sorted(used - exported)


def test_plugin_uses_only_checked_names():
    """Every ``binaryninja.X`` attribute and ``from binaryninja import X`` in the plugin is covered above."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    package = next(e.path for e in os.scandir(root) if e.is_dir() and os.path.isfile(os.path.join(e.path, "plugin.py")))
    referenced = set()
    for name in ("bn_adapter.py", "plugin.py"):
        with open(os.path.join(package, name), encoding="utf-8") as handle:
            module_tree = ast.parse(handle.read())
        for node in ast.walk(module_tree):
            if isinstance(node, ast.ImportFrom) and node.module == "binaryninja":
                referenced |= {alias.name for alias in node.names}
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "binaryninja":
                referenced.add(node.attr)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
                    and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "binaryninja"
                    and isinstance(node.args[1], ast.Constant)):
                referenced.add(node.args[1].value)
    assert referenced <= _star_exports(), sorted(referenced - _star_exports())


def test_settings_properties_follow_the_core_schema():
    from hashforge import plugin

    allowed = {
        "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue", "precision",
        "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden",
        "requiresRestart", "uiSelectionAction",
    }
    for key, properties in plugin.SETTINGS:
        assert set(properties) <= allowed, key
        assert {"title", "type", "description"} <= set(properties), key
        assert properties["type"] in {"array", "boolean", "number", "string", "object"}


def test_python_version_is_supported_by_binary_ninja():
    assert sys.version_info >= (3, 10)
    assert issubclass(fake.InstructionTextTokenType, enum.IntEnum)

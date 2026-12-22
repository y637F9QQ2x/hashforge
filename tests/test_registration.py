"""Load the plugin exactly as Binary Ninja does: the repository folder imported as a package.

Vector35 chooses the install folder name, so the entry point is imported under a
random package name here; any absolute import of the inner package would either
fail or load a second copy under the plain name, which the tests detect.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = next(
    entry.name
    for entry in os.scandir(ROOT)
    if entry.is_dir() and os.path.isfile(os.path.join(entry.path, "plugin.py"))
)


def _load_entry(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _unload(name: str) -> None:
    for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
        del sys.modules[module_name]


def _plain_package_modules():
    return {m for m in sys.modules if m == PACKAGE_DIR or m.startswith(PACKAGE_DIR + ".")}


def test_entry_point_registers_under_a_random_package_name():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    before = _plain_package_modules()
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        # every plugin module was imported relative to the random package
        assert f"{name}.{PACKAGE_DIR}.bn_adapter" in sys.modules
        assert f"{name}.{PACKAGE_DIR}.core.corpus" in sys.modules
        assert _plain_package_modules() == before

        names = [command.name for command in bn.PluginCommand.registered]
        assert names == [entry[1] for entry in plugin.COMMANDS]
        assert all(name.startswith("HashForge\\") for name in names)
        # the 8 original commands plus Look up hash value and the three corpus-management commands
        assert len(names) == 12
        assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
        assert bn.Settings.rejected == []
        assert len(bn.ConstantRenderer._registered_renderers) == 1
        assert len(bn.BinaryViewType.initial_analysis_callbacks) == 1

        # a second call is a no-op
        assert plugin.register() is False
        assert len(bn.PluginCommand.registered) == len(names)
        assert len(bn.ConstantRenderer._registered_renderers) == 1
        assert len(bn.BinaryViewType.initial_analysis_callbacks) == 1
    finally:
        _unload(name)


def test_every_registered_command_has_a_working_validity_check():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        bv = bn.BinaryView(b"\x00" * 16)
        func = bv.add_function(0, "f")
        for command in bn.PluginCommand.registered:
            args = (bv, func) if command.kind == "function" else (bv,)
            assert command.is_valid(*args) is True
            assert command.is_valid(*([None] * len(args))) is False
            assert command.description
    finally:
        _unload(name)


def test_entry_point_swallows_import_error_without_binary_ninja(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # makes "import binaryninja" raise ImportError
    try:
        module = _load_entry(name)
        assert module.__name__ == name
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_entry_point_reraises_import_errors_not_caused_by_binary_ninja(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    broken = f"{name}.{PACKAGE_DIR}.plugin"
    monkeypatch.setitem(sys.modules, broken, None)  # a broken plugin module (not a missing binaryninja)
    try:
        with pytest.raises(ImportError) as info:
            _load_entry(name)
        assert info.value.name == broken
        assert bn.PluginCommand.registered == []
        assert bn.Settings.schema == {}
    finally:
        _unload(name)

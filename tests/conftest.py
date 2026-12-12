"""Test bootstrap.

The fake ``binaryninja`` package must be importable before anything imports
the plugin, so its directory is inserted at the front of ``sys.path`` here,
at conftest import time.  The repository root (which contains the plugin
package directory) and this directory (for helper modules) follow.
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FAKE_BN = os.path.join(HERE, "fake_binaryninja")

for _path in (HERE, ROOT, FAKE_BN):
    if _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)

import binaryninja  # noqa: E402  (must resolve to the fake package)
import pytest  # noqa: E402

assert os.path.dirname(os.path.dirname(os.path.abspath(binaryninja.__file__))) == FAKE_BN, (
    "tests must run against the fake binaryninja package"
)

# The repository folder and the inner package are both named "hashforge", and the repository
# root holds Binary Ninja's entry point (__init__.py).  When a single test file is run, pytest's
# package setup for the root could import that entry point under the name "hashforge"; every
# later "from hashforge import ..." would then resolve to it.  Importing the inner package here
# binds the name first.
import hashforge as _package  # noqa: E402

assert os.path.dirname(os.path.abspath(_package.__file__)) == os.path.join(ROOT, "hashforge"), (
    "'hashforge' must resolve to the inner package, not to the repository's entry point"
)


@pytest.fixture(autouse=True)
def _fresh_fake_binaryninja():
    """Reset recorded fake-BN state around every test."""
    binaryninja._reset()
    yield
    binaryninja._reset()


@pytest.fixture
def bn():
    return binaryninja


@pytest.fixture
def plugin_env(tmp_path, monkeypatch):
    """Fresh plugin module state, a temporary BN user directory and registered settings."""
    from hashforge import bn_adapter, plugin

    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.CORPUS.invalidate()
    bn_adapter.INLINE.clear()
    bn_adapter.INLINE.enabled = True
    bn_adapter._RENDERER.clear()
    binaryninja.USER_DIRECTORY = str(tmp_path / "bn-user")
    plugin._register_settings()
    yield plugin
    plugin.CORPUS.invalidate()
    bn_adapter.INLINE.clear()
    bn_adapter._RENDERER.clear()

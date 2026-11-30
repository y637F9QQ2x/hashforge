from __future__ import annotations

import os

import pytest

from hashforge.core import fileio
from hashforge.core.errors import ParseError


def test_read_capped(tmp_path):
    path = tmp_path / "blob.bin"
    path.write_bytes(b"x" * 100)
    assert fileio.read_capped(str(path), 100) == b"x" * 100
    with pytest.raises(ParseError, match="larger than 99"):
        fileio.read_capped(str(path), 99)
    with pytest.raises(OSError):
        fileio.read_capped(str(tmp_path / "missing.bin"))


def test_atomic_write_creates_and_replaces(tmp_path):
    target = tmp_path / "nested" / "dir" / "out.json.gz"
    fileio.atomic_write(str(target), b"first")
    assert target.read_bytes() == b"first"
    fileio.atomic_write(str(target), b"second")
    assert target.read_bytes() == b"second"
    assert [p.name for p in target.parent.iterdir()] == ["out.json.gz"]


def test_atomic_write_cleans_up_on_failure(tmp_path, monkeypatch):
    target = tmp_path / "out.bin"
    target.write_bytes(b"original")

    def broken_replace(src, dst):
        raise OSError("disk on fire")

    monkeypatch.setattr(fileio.os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk on fire"):
        fileio.atomic_write(str(target), b"new")
    assert target.read_bytes() == b"original"
    assert [p.name for p in tmp_path.iterdir()] == ["out.bin"]


def test_atomic_write_ignores_cleanup_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(fileio.os, "replace", lambda src, dst: (_ for _ in ()).throw(OSError("boom")))
    monkeypatch.setattr(fileio.os, "unlink", lambda path: (_ for _ in ()).throw(OSError("locked")))
    with pytest.raises(OSError, match="boom"):
        fileio.atomic_write(str(tmp_path / "x.bin"), b"data")


def test_list_pe_files(tmp_path):
    for name in ("b.DLL", "a.dll", "c.exe", "notes.txt", "d.sys", "e.drv", "f.cpl"):
        (tmp_path / name).write_bytes(b"MZ")
    (tmp_path / "folder.dll").mkdir()
    found = [os.path.basename(path) for path in fileio.list_pe_files(str(tmp_path))]
    assert found == ["a.dll", "b.DLL", "c.exe", "d.sys", "e.drv", "f.cpl"]
    assert len(fileio.list_pe_files(str(tmp_path), max_files=2)) == 2
    assert [os.path.basename(p) for p in fileio.list_pe_files(str(tmp_path), extensions=(".sys",))] == ["d.sys"]
    with pytest.raises(OSError):
        fileio.list_pe_files(str(tmp_path / "missing"))


def test_directory_cap_fits_a_windows_system_folder():
    # System32 of Windows 11 (build 26300) holds 4,348 files with PE extensions
    assert fileio.MAX_DIRECTORY_FILES >= 8192

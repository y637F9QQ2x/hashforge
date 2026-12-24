from __future__ import annotations

import os
import threading

import pytest

from hashforge import fileio
from hashforge.core.errors import ParseError


def test_read_capped(tmp_path):
    path = tmp_path / "blob.bin"
    path.write_bytes(b"x" * 100)
    assert fileio.read_capped(str(path), 100) == b"x" * 100
    with pytest.raises(ParseError, match="larger than 99"):
        fileio.read_capped(str(path), 99)
    with pytest.raises(OSError):
        fileio.read_capped(str(tmp_path / "missing.bin"))


def test_read_capped_refuses_a_directory(tmp_path):
    folder = tmp_path / "folder.json.gz"
    folder.mkdir()
    with pytest.raises(ParseError, match="not a regular file"):
        fileio.read_capped(str(folder))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs os.mkfifo (POSIX)")
def test_read_capped_refuses_a_fifo_without_blocking(tmp_path):
    fifo = tmp_path / "pipe.json.gz"
    os.mkfifo(str(fifo))
    outcome = []

    def read():
        try:
            fileio.read_capped(str(fifo))
        except ParseError as exc:
            outcome.append(str(exc))

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(timeout=10)
    assert not reader.is_alive(), "read_capped blocked on a FIFO"
    assert outcome and "not a regular file" in outcome[0]


def test_atomic_write_creates_and_replaces(tmp_path):
    target = tmp_path / "nested" / "dir" / "out.json.gz"
    fileio.atomic_write(str(target), b"first")
    assert target.read_bytes() == b"first"
    fileio.atomic_write(str(target), b"second")
    assert target.read_bytes() == b"second"
    assert [p.name for p in target.parent.iterdir()] == ["out.json.gz"]


def test_atomic_write_keeps_the_target_on_failure(tmp_path, monkeypatch):
    target = tmp_path / "out.bin"
    target.write_bytes(b"original")
    real_replace = os.replace

    def broken_replace(src, dst):
        raise OSError("disk on fire")

    monkeypatch.setattr(fileio.os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk on fire"):
        fileio.atomic_write(str(target), b"new")
    assert target.read_bytes() == b"original"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.bin", "out.bin.tmp"]

    monkeypatch.setattr(fileio.os, "replace", real_replace)
    fileio.atomic_write(str(target), b"new")
    assert target.read_bytes() == b"new"
    assert [p.name for p in tmp_path.iterdir()] == ["out.bin"]


def test_atomic_write_propagates_write_errors(tmp_path, monkeypatch):
    target = tmp_path / "out.bin"
    target.write_bytes(b"original")

    def failing_fsync(descriptor):
        raise OSError("fsync failed")

    monkeypatch.setattr(fileio.os, "fsync", failing_fsync)
    with pytest.raises(OSError, match="fsync failed"):
        fileio.atomic_write(str(target), b"new")
    assert target.read_bytes() == b"original"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_atomic_write_honours_the_umask(tmp_path):
    current = os.umask(0o022)
    os.umask(current)
    target = tmp_path / "shared.json.gz"
    fileio.atomic_write(str(target), b"data")
    assert os.stat(target).st_mode & 0o777 == 0o666 & ~current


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


class _Entry:
    def __init__(self, directory, name):
        self.name = name
        self.path = os.path.join(directory, name)

    def is_file(self):
        return True


class _Listing:
    def __init__(self, entries):
        self._entries = entries

    def __enter__(self):
        return iter(self._entries)

    def __exit__(self, *exc_info):
        return False


@pytest.mark.parametrize("order", [("b.dll", "B.dll", "a.dll"), ("B.dll", "a.dll", "b.dll")])
def test_list_pe_files_order_does_not_depend_on_the_file_system(monkeypatch, order):
    directory = os.path.join("some", "dir")
    monkeypatch.setattr(fileio.os, "scandir", lambda path: _Listing([_Entry(path, name) for name in order]))
    assert [os.path.basename(p) for p in fileio.list_pe_files(directory)] == ["a.dll", "B.dll", "b.dll"]
    assert [os.path.basename(p) for p in fileio.list_pe_files(directory, max_files=2)] == ["a.dll", "B.dll"]


def test_directory_cap_fits_a_windows_system_folder():
    # A Windows 11 System32 folder holds more than 4,000 files with PE extensions
    assert fileio.MAX_DIRECTORY_FILES >= 8192

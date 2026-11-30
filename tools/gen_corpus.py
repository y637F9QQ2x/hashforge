#!/usr/bin/env python3
"""Regenerate the bundled export-name corpus from a directory of DLLs.

Usage (on Windows, from the repository root)::

    python tools/gen_corpus.py --dll-dir C:\\Windows\\System32 --output <package>/data/exports.json.gz

Only exported *names* are extracted (no code, no other file content).  The
module list defaults to DEFAULT_MODULES below; pass module file names as extra
arguments to override it.  The JSON content is deterministic for identical
inputs; the compressed bytes also depend on the zlib build of the interpreter.
This script is a development tool and is not used by the plugin at run time.
"""

from __future__ import annotations

import argparse
import importlib
import os
import sys
from pathlib import Path

DEFAULT_MODULES = (
    "advapi32.dll", "amsi.dll", "authz.dll", "bcrypt.dll", "cabinet.dll", "cfgmgr32.dll",
    "combase.dll", "comctl32.dll", "comdlg32.dll", "credui.dll", "crypt32.dll", "cryptbase.dll",
    "cryptsp.dll", "dbgcore.dll", "dbghelp.dll", "dnsapi.dll", "dsrole.dll", "fltlib.dll",
    "gdi32.dll", "imagehlp.dll", "iphlpapi.dll", "kernel32.dll", "kernelbase.dll", "mpr.dll",
    "msvcrt.dll", "mswsock.dll", "ncrypt.dll", "netapi32.dll", "netutils.dll", "ntdll.dll",
    "ntdsapi.dll", "ole32.dll", "oleaut32.dll", "powrprof.dll", "propsys.dll", "psapi.dll",
    "rasapi32.dll", "rpcrt4.dll", "samcli.dll", "sechost.dll", "secur32.dll", "setupapi.dll",
    "shcore.dll", "shell32.dll", "shlwapi.dll", "srvcli.dll", "sspicli.dll", "taskschd.dll",
    "ucrtbase.dll", "urlmon.dll", "user32.dll", "userenv.dll", "vcruntime140.dll", "version.dll",
    "wevtapi.dll", "winhttp.dll", "wininet.dll", "winmm.dll", "winscard.dll", "winspool.drv",
    "winsta.dll", "wintrust.dll", "wkscli.dll", "wlanapi.dll", "wldap32.dll", "ws2_32.dll",
    "wtsapi32.dll",
)

ROOT = Path(__file__).resolve().parent.parent


def _load_core():
    """Import the package's core modules without hard-coding the package name."""
    for child in sorted(ROOT.iterdir()):
        if (child / "__init__.py").is_file() and (child / "core" / "pe_exports.py").is_file():
            sys.path.insert(0, str(ROOT))
            pe_exports = importlib.import_module(f"{child.name}.core.pe_exports")
            corpus = importlib.import_module(f"{child.name}.core.corpus")
            fileio = importlib.import_module(f"{child.name}.core.fileio")
            return pe_exports, corpus, fileio
    raise SystemExit("could not locate the package directory next to tools/")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dll-dir", required=True, help="directory containing the DLLs")
    parser.add_argument("--output", required=True, help="output .json.gz path")
    parser.add_argument("modules", nargs="*", help="module file names (default: built-in list)")
    args = parser.parse_args(argv)

    pe_exports, corpus, fileio = _load_core()
    modules = []
    missing = []
    for name in args.modules or DEFAULT_MODULES:
        path = os.path.join(args.dll_dir, name)
        if not os.path.isfile(path):
            missing.append(name)
            continue
        exports = pe_exports.parse_pe_exports(fileio.read_capped(path))
        modules.append((name.lower(), list(exports.names)))
        print(f"{name:22s} {len(exports.names):6d} names ({exports.skipped} skipped)")
    blob = corpus.encode_exports(modules)
    fileio.atomic_write(args.output, blob)
    total = sum(len(names) for _, names in corpus.decode_exports(blob))
    print(f"wrote {args.output}: {len(modules)} modules, {total} names, {len(blob)} bytes")
    if missing:
        print("missing: " + ", ".join(missing), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

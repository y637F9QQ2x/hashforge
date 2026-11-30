# HashForge

Offline API-hash resolver for Binary Ninja. Shellcode and malware often locate
Windows APIs by hashing export names instead of importing them. HashForge
recognises such 32-bit hash constants, names them in comments, and shows the
resolved name next to the constant in decompiled code, for example:

```
eax = sub_401000(0x726774c /* kernel32!LoadLibraryA */);
```

Everything runs locally. HashForge ships its own export-name corpus, computes
the hashes itself and never accesses the network.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Install](#install)
- [Usage](#usage)
- [Configuration](#configuration)
- [Algorithms](#algorithms)
- [Custom algorithms](#custom-algorithms)
- [Corpus and data files](#corpus-and-data-files)
- [Security](#security)
- [Limitations](#limitations)
- [Tests](#tests)
- [Repository layout](#repository-layout)
- [Credits and license](#credits-and-license)

## Features

- Resolves integer constants found in the disassembly and in Medium Level IL of
  one function or of all functions, using 22 built-in hash algorithms, optional
  custom algorithms and an optional XOR key.
- Writes a comment at every resolved constant, for example
  `[HashForge] 0x0726774c = kernel32.dll!LoadLibraryA (ror13_additive)`.
  Existing comment text is kept; only lines starting with `[HashForge]` are
  added, replaced or removed.
- Renders resolved constants in High Level IL and its language views (such as
  Pseudo C) as `0x726774c /* kernel32!LoadLibraryA */`, using Binary Ninja's
  constant renderer API. Only values resolved in the same binary are rendered.
- Scans readable segments for hash tables: runs of at least three consecutive,
  distinct known hashes stored as 32-bit words, or as 64-bit words whose upper
  half is zero, at offsets that are a multiple of the word size. Every entry
  gets a comment.
- Identifies the algorithm behind known `name=hash` samples, including a
  32-bit XOR or additive key (needs two or more samples) and the rotation
  count of generic `h = ror(h, n) + c` hashes.
- Builds the corpus offline: the bundled names of 67 Windows DLLs, plus names
  added from the open binary's exports or from a folder of DLLs, which are read
  with HashForge's own PE export-table parser.
- Exports the computed hash database to a `.json.gz` file that can be loaded
  again, for example on an air-gapped machine.
- Stores what was resolved in the analysis database, so inline rendering comes
  back when the database is reopened. All annotations of one command form a
  single undo step.

## Requirements

- Binary Ninja 6.0 (build 10601) or later. The plugin is pure Python; it uses
  `PluginCommand`, `Settings`, `BackgroundTaskThread` and `ConstantRenderer`.
- Python 3.10 or newer for Binary Ninja's Python plugins.
- No third-party Python packages.

## Install

Use the Extension Manager (`Plugins > Manage Extensions`) once the plugin is
listed there. To install manually, copy or clone this repository into the
Binary Ninja user plugin folder (`Plugins > Open Plugin Folder...`) and
restart Binary Ninja. The name of the folder does not matter.

## Usage

All commands are in the `Plugins > HashForge` menu.

| Command | What it does |
|---|---|
| Resolve API hashes in all functions | Resolves constants in every function, adds comments, shows a report (UI only). Runs as a cancellable background task. |
| Resolve API hashes in current function | The same for the selected function. |
| Scan data for hash tables | Scans readable segments for hash tables and comments every entry. |
| Identify hash algorithm... | Asks for samples such as `LoadLibraryA=0x0726774C, GetProcAddress=0x7802F749` and reports which algorithm, key or rotation explains all of them. |
| Corpus > Add exports of this binary | Adds the exported names of the open binary (for example a DLL from the analysed system) to the user corpus. |
| Corpus > Import exports from DLL folder... | Reads the export tables of every `.dll`, `.exe`, `.sys`, `.drv`, `.ocx`, `.cpl` and `.efi` file in a folder (not recursive) and adds the names to the user corpus. At most 16,384 files are read, in name order; a warning is logged when the folder holds more. |
| Corpus > Export hash database... | Writes the hash lookup for the enabled algorithms to a `.json.gz` file. |
| Clear HashForge annotations | Removes the HashForge comment lines and the stored state from the binary. |

A typical session:

1. Open the sample and run **Resolve API hashes in all functions**.
2. If nothing resolves but you know (for example from a debugger) which API
   one constant stands for, run **Identify hash algorithm...** with that
   `name=hash` pair; add a second pair to detect an XOR or additive key. Put a
   reported XOR key into the `hashforge.xorKey` setting and resolve again.
3. Run **Scan data for hash tables** to find arrays of hashes in data.

The first command after starting Binary Ninja hashes every corpus name with
every enabled algorithm (about 23,000 names; a few seconds with all 22
algorithms). The result is cached until the settings or a corpus file change.

## Configuration

Settings are under `Settings > HashForge`. They are stored per user only (not
per project or per database).

| Setting | Default | Meaning |
|---|---|---|
| `hashforge.algorithms` | all 22 built-in names | Built-in algorithms to use. An empty list enables all of them. |
| `hashforge.customAlgorithms` | empty | Custom algorithms, one `name: program` entry each (see below). They are always used. |
| `hashforge.xorKey` | empty | 32-bit key XORed into every constant before lookup (`0x` hex or decimal). |
| `hashforge.minValue` | 65536 | Constants below this value are never treated as hashes. |
| `hashforge.minTableRun` | 3 | Minimum number of consecutive distinct known hashes that form a table. |
| `hashforge.useBundledCorpus` | true | Use the bundled export names. |
| `hashforge.extraDatabases` | empty | Paths of hash database files (written by **Export hash database...**) to load as well. Built-in algorithms that `hashforge.algorithms` leaves out are ignored in these files too. |
| `hashforge.addComments` | true | Write comments at resolved constants and table entries. |
| `hashforge.inlineRendering` | true | Render resolved names in High Level IL. A change takes effect the next time a HashForge command runs or a database is opened. |
| `hashforge.scanIL` | true | Also look at Medium Level IL constants, which finds values that are built by more than one instruction. |

Constants are compared as unsigned 32-bit values; negative 32-bit values and
64-bit sign extensions of 32-bit values are accepted. A few common sentinel
values (such as `0xFFFFFFFF`, `0x80000000` and debug-heap fill patterns) are
never reported.

## Algorithms

All algorithms produce unsigned 32-bit values. `c` is the current byte.

| Algorithm | Definition |
|---|---|
| `ror13` | `h = ror(h, 13) + c`, starting at 0, no terminator (classic shellcode hash) |
| `ror13_additive` | Metasploit `block_api`: `ror13` of the module name (upper-cased, UTF-16LE, including the two-byte terminator) plus `ror13` of the function name including its NUL byte |
| `crc32` | CRC-32 as computed by zlib |
| `djb2` | `h = h * 33 + c`, starting at 5381 |
| `fnv1_32` | FNV-1, 32-bit |
| `fnv1a_32` | FNV-1a, 32-bit |
| `sdbm` | `h = c + (h << 6) + (h << 16) - h` (that is, `h * 65599 + c`) |
| `jenkins_oaat` | Bob Jenkins' one-at-a-time hash |

Each algorithm except `ror13_additive` also exists in two variants: `_upper`
hashes the name with ASCII letters upper-cased, `_wide` hashes its UTF-16LE
form. The variants are `ror13_upper`, `ror13_wide`, `crc32_upper`,
`crc32_wide`, `djb2_upper`, `djb2_wide`, `fnv1_32_upper`, `fnv1_32_wide`,
`fnv1a_32_upper`, `fnv1a_32_wide`, `sdbm_upper`, `sdbm_wide`,
`jenkins_oaat_upper` and `jenkins_oaat_wide`.

Known-answer checks in the test suite include the Metasploit constants for 24
APIs (for example `kernel32.dll!LoadLibraryA = 0x0726774C`),
`ror13("LoadLibraryA") = 0xEC0E4E8E`, the published FNV and Jenkins test
vectors, the CRC-32 check value and a comparison with `zlib.crc32`.

## Custom algorithms

`hashforge.customAlgorithms` takes entries such as:

```
mydjb2: init 5381; h = h * 33 + c;
rol7xor_upper: h = rol(h, 7) ^ c;
oaat: h = h + c; h = h + shl(h, 10); h = h ^ shr(h, 6); final h = h + shl(h, 3); final h = h ^ shr(h, 11); final h = h + shl(h, 15);
```

The program language:

- `init <number>` sets the start value of `h` (default 0).
- `h = <expression>;` runs once for every byte `c` of the name.
- `final h = <expression>;` runs once after the last byte (`c` is not available).
- Operators, from lowest to highest precedence: `|`, `^`, `&`, `+ -`, `*`,
  and the unary `~` and `-`. Functions: `rol(x, n)`, `ror(x, n)`, `shl(x, n)`,
  `shr(x, n)`; counts are taken modulo 32. Numbers are decimal, `0x` hex or
  `0b` binary and must fit in 32 bits. All arithmetic wraps at 32 bits. `#`
  starts a comment.
- A name ending in `_upper` hashes the ASCII upper-cased export name, a name
  ending in `_wide` its UTF-16LE form. Names may not reuse a built-in name.

Programs are parsed by a hand-written parser and evaluated without `eval` or
`exec`. Limits: 4096 characters, 2048 tokens, 64 statements, parentheses and
function calls nested at most 9 levels deep (fewer when unary operators are
stacked inside them), expression trees at most 128 levels deep (for example
a chain of at most 128 operands joined by `+`) and 10,000 evaluation steps per
hashed name. A name that would exceed the step
limit is skipped and counted in the log. Invalid entries are reported in the
log and ignored.

## Corpus and data files

- Bundled corpus: `hashforge/data/exports.json.gz`, the export names of 67
  Windows DLLs (22,985 names). How it was generated is described in
  `hashforge/data/PROVENANCE.md`; `tools/gen_corpus.py` regenerates it from
  any folder of DLLs.
- User corpus: `<Binary Ninja user folder>/hashforge/user_exports.json.gz`,
  created by the two corpus commands. Names are merged with the bundled ones.
- Hash database (`hashforge-hashdb` JSON, gzip-compressed): written by
  **Export hash database...** and loaded through `hashforge.extraDatabases`.
  It maps every hash of every algorithm to `module!export`, keeping all names,
  in their original order, when two collide.
- Per-binary state: stored as database metadata under the key
  `hashforge.state` (resolved values and the addresses that got a comment).

## Security

- No network access, no telemetry, no `eval`/`exec`, no subprocesses.
- Files are read only when a command asks for them or when they are listed in
  the settings. PE files, corpus files, hash databases and the stored state
  are parsed with explicit bounds checks and hard limits (for example 64 MiB
  decompressed for corpus files, 65,535 export names per PE file, rejection of
  over-long JSON numbers and deep nesting). Malformed input raises a single
  error type that is reported in the log.
- Corpus and database files are written atomically (temporary file, then
  rename).

## Limitations

- Only 32-bit hashes. The custom language has no conditionals, loops or
  lookup tables, so table-driven hashes (for example CRC variants with other
  polynomials) cannot be described.
- Constants are taken from disassembly operands and from Medium Level IL
  constants. Hashes that are computed at run time or read through pointers
  are not found unless they sit in a data table that the scanner sees.
- More corpus names and more enabled algorithms mean more chances of a
  coincidental match; check results that look out of place. Resolution is
  limited to values of at least `hashforge.minValue`.
- Inline rendering covers High Level IL and its language views. Disassembly,
  Low Level IL and Medium Level IL show the comments.
- The bundled corpus comes from a single Windows build (10.0.26300, x64). Use
  the corpus commands to add other DLLs or versions.
- The table scanner reads at most 64 MiB of each segment, and only words at
  offsets that are a multiple of the word size (4 or 8) from the segment
  start. A table at an unaligned offset, as hand-written shellcode sometimes
  places it, is not found.
- Undo removes the comments of a command but not the stored state, so inline
  labels stay until **Clear HashForge annotations** is run.

## Tests

Run from the repository root:

```
python -m pip install pytest
python -m pytest tests/ -v
```

The tests need only the standard library and pytest. Binary Ninja itself is
replaced by a stub of its Python API (`tests/fake_binaryninja`), so no license
is required. The suite covers:

- known-answer vectors for every algorithm family and the 24 Metasploit
  constants, also resolved through the bundled corpus;
- DSL programs that must equal the built-in algorithms, rejection of invalid
  programs, the step limit, and fuzzing with 2,500 random sources in each of
  three generators;
- the XOR/additive key solvers with synthetic keys, rotation detection for
  every count from 1 to 31, and algorithm identification;
- the table scanner on crafted buffers (alignment, endianness, 64-bit slots,
  run splitting) and 2,000 random buffers;
- the PE export parser on generated PE32 and PE32+ images, malformed images,
  the local `kernel32.dll` when present, and 3,000 mutated images;
- corpus and hash-database encoding, decoding, caps and 2,500 mutated blobs
  for each format, plus 2,500 mutated state documents, and the order of
  colliding labels after a reload or a merge;
- the Binary Ninja glue against the stub: commands, settings, background
  tasks, comments, undo grouping, metadata, the constant renderer, and
  registration of the folder under a random package name;
- static rules: relative imports only, standard-library-only core, no
  `eval`/`exec`/network/process modules, Python 3.10 compatible syntax;
- `plugin.json` fields and the license text.

`tests/test_api_conformance.py` additionally parses the Python API sources of
a local Binary Ninja installation (found automatically or through
`BN_INSTALL_DIR`) and checks that every API name, signature and enum value the
plugin and the stub use exists there. It is skipped when no installation is
found.

Not covered: the plugin has not been run inside a live Binary Ninja session by
the test suite. Menus, the settings UI and on-screen inline rendering are
exercised only against the stub and the API sources.

Last local run for this release (Windows 11, Binary Ninja 6.0 API sources
present): 734 passed on each of Python 3.10.22, 3.11.18, 3.12.16, 3.13.18 and
3.14.6; without an installation the API conformance module is skipped (615
passed, 1 skipped). Line and branch coverage of the package is 99%.

## Repository layout

```
__init__.py              entry point loaded by Binary Ninja
plugin.json              extension manifest
hashforge/
  plugin.py              settings, commands, background tasks
  bn_adapter.py          Binary Ninja glue and the constant renderer
  core/                  standard-library-only logic
    algorithms.py        hash functions and the algorithm registry
    corpus.py            export-name corpus and hash database
    dsl.py               custom algorithm language
    solver.py            XOR/additive key and rotation solvers, identification
    scanner.py           hash table scanner
    pe_exports.py        PE export-table parser
    resolver.py          lookup policy and inline label registry
    annotate.py          comments, labels and reports
    state.py             per-binary stored state
    config.py            settings and prompt parsing
    binreader.py, jsonsafe.py, fileio.py, bundled.py, errors.py
  data/                  bundled corpus and its provenance
tests/                   pytest suite and the Binary Ninja stub
tools/gen_corpus.py      regenerates the bundled corpus (not used at run time)
```

## Credits and license

MIT License, copyright (c) 2026 y637F9QQ2x. See `LICENSE`.

The `ror13_additive` algorithm reproduces the hash used by the `block_api`
stub of the Metasploit Framework; no Metasploit code is included. HashForge is
not affiliated with Vector 35 or Microsoft. Binary Ninja is a trademark of
Vector 35 Inc.; Windows is a trademark of Microsoft Corporation.

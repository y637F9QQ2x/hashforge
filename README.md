# HashForge

Offline API-hash resolver for Binary Ninja. Shellcode and malware often locate
Windows APIs by hashing export names instead of importing them. HashForge
recognises such 32-bit hash constants, names them in comments, and shows the
resolved name next to the constant in decompiled code, for example:

```
eax = sub_401000(0x726774c /* kernel32!LoadLibraryA */);
```

Everything runs locally. HashForge computes the hashes itself, from export
names that you add from DLLs on your own system, and never accesses the
network. It ships no export names of its own (see
[Corpus and data files](#corpus-and-data-files)).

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
- [Development](#development)
- [Repository layout](#repository-layout)
- [Prior art](#prior-art)
- [License](#license)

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
  half is zero, at offsets that are a multiple of the word size (optionally at
  every byte offset). Every entry gets a comment.
- Identifies the algorithm behind known `name=hash` or `module!name=hash`
  samples, including a 32-bit XOR or additive key (needs two or more samples)
  and generic rotation hashes (`h = ror(h, n) + c` or `^ c`, over the raw,
  ASCII upper-cased or UTF-16LE name, with or without the NUL terminator), for
  which it writes a ready `hashforge.customAlgorithms` entry.
- Lists every name and algorithm one constant resolves to, and reports how
  many constants each algorithm resolved.
- Builds its corpus offline from names you add: the exports of the open
  binary, or of every DLL in a folder, read with HashForge's own PE
  export-table parser.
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

All commands are in the `Plugins > HashForge` menu. Every command runs its
work in a background task, after any dialog it shows. While the corpus is
empty, the resolve, scan and export commands say so and change nothing.

| Command | What it does |
|---|---|
| `Plugins > HashForge > Resolve API hashes in all functions` | Resolves constants in every function, adds comments, shows a report (UI only). A function whose instructions or IL cannot be read is skipped and counted in the log. |
| `Plugins > HashForge > Resolve API hashes in current function` | The same for the selected function. |
| `Plugins > HashForge > Scan data for hash tables` | Scans readable segments for hash tables and comments every entry. Progress is shown as a percentage; cancelling keeps and annotates the tables found so far. |
| `Plugins > HashForge > Identify hash algorithm...` | Asks for samples such as `LoadLibraryA=0xEC0E4E8E, GetProcAddress=0x7C0DFCAA` and reports which algorithm, key or rotation hash explains all of them. A sample written as `module!name=hash` (for example `kernel32.dll!LoadLibraryA=0x0726774C`) carries its module: algorithms that also hash the module name (`ror13_additive`, Metasploit `block_api`) are tried only when every sample has one, and the other algorithms hash the part after `!`. For a rotation hash the report lists a ready `hashforge.customAlgorithms` entry. |
| `Plugins > HashForge > Look up hash value...` | Asks for a constant (`0x` hex or decimal) and lists every name and algorithm it resolves to under the current settings (enabled algorithms, XOR key, minimum value), also when a comment shows only the first four with "(+N more)". |
| `Plugins > HashForge > Corpus > Add exports of this binary` | Adds the exported names of the open binary (for example a DLL from the analysed system) to the user corpus. |
| `Plugins > HashForge > Corpus > Import exports from DLL folder...` | Reads the export tables of every `.dll`, `.exe`, `.sys`, `.drv`, `.ocx`, `.cpl` and `.efi` file in a folder (not recursive) and adds the names to the user corpus. At most 16,384 files are read, in name order; a warning is logged when the folder holds more. |
| `Plugins > HashForge > Corpus > Export hash database...` | Writes the hash lookup for the enabled algorithms to a `.json.gz` file. |
| `Plugins > HashForge > Corpus > Show corpus summary` | Lists the modules of the user corpus with their number of export names (report in the UI, totals in the log). |
| `Plugins > HashForge > Corpus > Remove module...` | Asks for a module name (for example `kernel32.dll`) and removes it and its export names from the user corpus. |
| `Plugins > HashForge > Corpus > Clear corpus...` | After a confirmation, removes every module and export name from the user corpus. Files listed in `hashforge.extraDatabases` are not changed. |
| `Plugins > HashForge > Clear HashForge annotations` | Removes the HashForge comment lines and the stored state from the binary. If it is cancelled, the stored state is kept; run it again to finish. |

A typical session:

1. Once, build the corpus from DLLs of the system the sample targets: run
   **Import exports from DLL folder...** on a folder of DLLs, or open a DLL
   and run **Add exports of this binary**. The names are kept in the user
   corpus for later sessions.
2. Open the sample and run **Resolve API hashes in all functions**.
3. If nothing resolves but you know (for example from a debugger) which API
   one constant stands for, run **Identify hash algorithm...** with that
   `name=hash` pair; add a second pair to detect an XOR or additive key. Put a
   reported XOR key into the `hashforge.xorKey` setting, or a reported
   custom-algorithm entry into `hashforge.customAlgorithms`, and resolve
   again. Identification needs no corpus.
4. Run **Scan data for hash tables** to find arrays of hashes in data.

A folder holding only the DLLs you need (for example copies of
`kernel32.dll`, `ntdll.dll`, `ws2_32.dll`, `wininet.dll` and `advapi32.dll`)
keeps the corpus small and fast. Importing a whole Windows system folder
(several thousand files, more than 100,000 names) also works, but reading the
files can take minutes, depending on the disk and on any on-access virus
scanner; the task shows its progress and can be cancelled.

The first command after starting Binary Ninja, and the first after the corpus
changes, hashes every corpus name with every enabled algorithm. This takes
seconds for a few thousand names and can take tens of seconds for a whole
system folder with all 22 algorithms. The result is cached until the settings
or a corpus file change.

## Configuration

Settings are under `Settings > HashForge`. They are stored per user only (not
per project or per database).

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `hashforge.algorithms` | Algorithms | all 22 built-in names | Built-in algorithms to use. An empty list enables all of them. |
| `hashforge.customAlgorithms` | Custom algorithms | empty | Custom algorithms, one `name: program` entry each (see below). They are always used. |
| `hashforge.xorKey` | XOR key | empty | 32-bit key XORed into every constant before lookup (`0x` hex or decimal). |
| `hashforge.minValue` | Minimum constant value | 65536 | Constants below this value are never treated as hashes. |
| `hashforge.minTableRun` | Minimum table length | 3 | Minimum number of consecutive distinct known hashes that form a table. |
| `hashforge.extraDatabases` | Extra hash databases | empty | Paths of hash database files (written by **Export hash database...**) to load as well. Built-in algorithms that `hashforge.algorithms` leaves out are ignored in these files too. |
| `hashforge.addComments` | Add comments | true | Write comments at resolved constants and table entries. |
| `hashforge.inlineRendering` | Inline rendering | true | Render resolved names in High Level IL. A change takes effect the next time a HashForge command runs or a database is opened. |
| `hashforge.scanIL` | Scan IL constants | true | Also look at Medium Level IL constants, which finds values that are built by more than one instruction. |
| `hashforge.scanUnaligned` | Scan unaligned tables | false | **Scan data for hash tables** also looks for tables at offsets that are not a multiple of the word size (packed tables in shellcode). The scan then reads every segment once per byte offset of a word, so it takes up to eight times longer. |

Earlier releases also had a `hashforge.useBundledCorpus` setting. It is no
longer read, because HashForge no longer ships a corpus; names already in the
user corpus, and stored per-binary state, are kept as they are.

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

- HashForge ships no export names and no other data files. Windows export
  names are read from DLLs that you supply, on your own machine; HashForge
  never sends them anywhere.
- User corpus: `<Binary Ninja user folder>/hashforge/user_exports.json.gz`,
  created by the two corpus commands that add names. It is the only source of
  names that HashForge hashes itself. **Show corpus summary** lists it,
  **Remove module...** and **Clear corpus...** shrink it.
- Hash database (`hashforge-hashdb` JSON, gzip-compressed): written by
  **Export hash database...** and loaded through `hashforge.extraDatabases`.
  It maps every hash of every algorithm to `module!export`, keeping all names,
  in their original order, when two collide. A user corpus or hash database
  holds names read from the DLLs you imported; whether you may share such a
  file with others depends on where those DLLs came from.
- Per-binary state: stored as database metadata under the key
  `hashforge.state` (resolved values and the addresses that got a comment).
  If the stored state cannot be read (for example because a newer HashForge
  wrote it), the resolve and scan commands report this and change nothing;
  **Clear HashForge annotations** resets it. The state holds at most 1,000,000
  comment addresses, 500,000 values and 32 MiB of text; when it is full, the
  remaining comments are not written and a warning is logged.

## Security

- No network access, no telemetry, no `eval`/`exec`, no subprocesses.
- Files are read only when a command asks for them or when they are listed in
  the settings. PE files, corpus files, hash databases and the stored state
  are parsed with explicit bounds checks and hard limits (for example 64 MiB
  decompressed for corpus files, 65,535 export names per PE file, rejection of
  over-long JSON numbers, deep nesting and documents with more objects and
  arrays than a valid file can hold). Only regular files are read. Malformed
  input raises a single error type that is reported in the log.
- Corpus and database files are written atomically (`<name>.tmp`, then
  rename), and only when the result can be loaded again: a corpus or database
  that would exceed the loaders' limits is refused and the old file is kept.

## Limitations

- Only 32-bit hashes. The custom language has no conditionals, loops or
  lookup tables, so table-driven hashes (for example CRC variants with other
  polynomials) cannot be described.
- Constants are taken from disassembly operands and from Medium Level IL
  constants. Hashes that are computed at run time or read through pointers
  are not found unless they sit in a data table that the scanner sees.
- **Identify hash algorithm...** tries `ror13_additive` (Metasploit
  `block_api`), whose value depends on the module name as well, only when
  every sample is written as `module!name=hash`. A sample name that contains
  `!` is always read this way (no PE export name contains `!`). The rotation
  search covers rotations by 1 to 31 with `+` or `^`, raw, ASCII upper-cased
  or UTF-16LE names and an optional NUL terminator; lower-cased names, hashes
  of module names alone and other hash shapes are not tried.
- The resolve report counts the constants each algorithm explains. Real
  samples nearly always use one algorithm, so a few hits spread over many
  algorithms are more likely to be coincidental matches.
- More corpus names and more enabled algorithms mean more chances of a
  coincidental match; check results that look out of place. Resolution is
  limited to values of at least `hashforge.minValue`.
- The hash lookup holds at most 16,000,000 entries (export names x enabled
  algorithms, about 727,000 names with all 22 built-in algorithms). A larger
  user corpus is not hashed, and hash databases that would push the combined
  lookup over this budget are ignored; a warning names the cause in both
  cases. A hash database holds at most 4,096 algorithms and 64 MiB of JSON,
  so **Export hash database...** writes about 68,000 names with all 22
  built-in algorithms; for a larger corpus it reports the size and writes
  nothing, and enabling fewer algorithms makes the database smaller.
- Inline rendering covers High Level IL and its language views. Disassembly,
  Low Level IL and Medium Level IL show the comments. Constants that Binary
  Ninja renders as pointers, or whose expression type is a named type (for
  example a DWORD typedef) instead of a plain 4- or 8-byte integer, get the
  comment but no inline label.
- HashForge ships no export-name corpus, so nothing resolves until you add
  names with the corpus commands or load a hash database. Earlier releases
  bundled the export names of 67 Windows DLLs; that file was removed because
  it was derived from Microsoft's binaries and its license could not be
  stated with certainty.
- The table scanner reads at most 64 MiB of each segment and 512 MiB of
  segments in total (a warning names the first segment left out). By default
  it reads only words at offsets that are a multiple of the word size (4 or 8)
  from the segment start, so a table at an unaligned offset, as hand-written
  shellcode sometimes places it, is found only with `hashforge.scanUnaligned`
  enabled.
- One table is reported with at most 4,096 entries; a longer run continues as
  the next table, which starts where the previous one ends. One scan reports
  at most 100,000 table entries; when it stops there, a warning says that
  later tables were not scanned.
- Undo removes the comments of a command but not the stored state, so inline
  labels stay until **Clear HashForge annotations** is run.

## Development

Run the tests from the repository root:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

`python -m coverage report` fails when line and branch coverage of
`hashforge/core` drops below 90%. Optional environment variables:

| Variable | Effect |
|---|---|
| `HASHFORGE_REAL_BINARIES=1` | Also parses the local `kernel32.dll` (`%SystemRoot%\System32`) with the PE export parser. Skipped by default, because the result depends on the machine. |
| `BN_INSTALL_DIR=<folder>` | Binary Ninja installation whose Python API sources `tests/test_api_conformance.py` checks (found automatically in the usual install folders). |

The tests need only the standard library and pytest. Binary Ninja itself is
replaced by a stub of its Python API (`tests/fake_binaryninja`), so no license
is required. The suite covers:

- known-answer vectors for every algorithm family and the 24 Metasploit
  constants, also resolved through a corpus built by the test;
- DSL programs that must equal the built-in algorithms, rejection of invalid
  programs, the step limit, and fuzzing with 2,500 random sources in each of
  three generators;
- the XOR/additive key solvers with synthetic keys, rotation detection for
  every count from 1 to 31, and algorithm identification (rotation variants,
  `module!name` samples and the generated custom-algorithm entries, which are
  compiled and checked against the samples);
- the table scanner on crafted buffers (alignment, endianness, 64-bit slots,
  run splitting) and 2,000 random buffers;
- the PE export parser on generated PE32 and PE32+ images, malformed images,
  3,000 mutated images, and the local `kernel32.dll` when
  `HASHFORGE_REAL_BINARIES=1` is set;
- corpus and hash-database encoding, decoding, caps and 2,500 mutated blobs
  for each format, plus 2,500 mutated state documents, and the order of
  colliding labels after a reload or a merge;
- 2,000 seeded mutations each for the hardened JSON reader, the sample
  parser, the number parser and the custom-algorithm parser
  (`tests/test_core_fuzz.py`);
- the Binary Ninja glue against the stub: commands, settings, background
  tasks, comments, undo grouping, metadata, the constant renderer, and
  registration of the folder under a random package name;
- static rules: relative imports only, standard-library-only core without
  file access, no `eval`/`exec`/network/process modules, Python 3.10
  compatible syntax, and no data files in the package or the tests (every test
  input is generated by the tests);
- `plugin.json` fields and the license text.

`tests/test_api_conformance.py` additionally parses the Python API sources of
a local Binary Ninja installation (found automatically or through
`BN_INSTALL_DIR`) and checks that every API name, signature and enum value the
plugin and the stub use exists there. It is skipped when no installation is
found.

Not covered: the plugin has not been run inside a live Binary Ninja session by
the test suite. Menus, the settings UI and on-screen inline rendering are
exercised only against the stub and the API sources.

## Repository layout

```
__init__.py              entry point loaded by Binary Ninja
plugin.json              extension manifest
hashforge/
  plugin.py              settings, commands, background tasks
  bn_adapter.py          Binary Ninja glue and the constant renderer
  fileio.py              size-capped reads, atomic writes, DLL folder listing
  core/                  standard-library-only logic (no file I/O)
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
    binreader.py, jsonsafe.py, errors.py
tests/                   pytest suite and the Binary Ninja stub
```

## Prior art

The tools below resolve API hashes as well, and HashForge builds on ideas
they made public. HashDB and its community-maintained collection cover many
more hash algorithms than HashForge does.

HashForge works offline from export names that you read from DLLs on your own
system. Inside Binary Ninja it resolves the constants of one function or of
the whole program in one step, scans data segments for tables of known
hashes, recovers a 32-bit XOR or additive key or a rotation hash from known
name and hash samples, accepts custom algorithms written in a small sandboxed
language, and labels resolved constants inline in High Level IL through
Binary Ninja's constant renderer.

- [HashDB for IDA](https://github.com/OALabs/hashdb-ida) by OALabs
  (BSD-3-Clause), together with the HashDB lookup service and its
  community-maintained collection of hash algorithms, resolves hashes from IDA
  Pro, hunts for the algorithm behind a hash, applies XOR keys and resolves
  whole tables of hashes.
- [HashDB for Binary Ninja](https://github.com/cxiao/hashdb_bn)
  (`cxiao/hashdb_bn`, BSD-3-Clause), maintained by cxiao as a fork of
  [OALabs/hashdb-bn](https://github.com/OALabs/hashdb-bn), which Vector 35
  originally wrote, brings HashDB lookups to Binary Ninja.
- [binjaextras](https://github.com/xorhex/binjaextras) by xorhex (MIT) is a
  collection of Binary Ninja features for Windows malware analysis that
  includes offline API-hash lookups.
- `shellcode_hashes` in [flare-ida](https://github.com/mandiant/flare-ida) by
  Mandiant (Apache-2.0) builds a database of precomputed API-name hashes and
  searches IDA Pro databases for them.
- The `ror13_additive` algorithm, and the 24 known-answer constants the tests
  check it against, come from the `block_api` routine by Stephen Fewer in the
  [Metasploit Framework](https://github.com/rapid7/metasploit-framework)
  (Rapid7, BSD-3-Clause).
- The other hash functions are the published work of their authors: djb2 by
  Daniel J. Bernstein; FNV by Glenn Fowler, Landon Curt Noll and Kiem-Phong Vo
  (public domain); the hash of sdbm, the public-domain database library by
  Ozan Yigit; and the one-at-a-time hash by Bob Jenkins. CRC-32 is computed
  with Python's `zlib` module.

No code from these projects is used; this implementation follows the public
PE format documentation and the published descriptions of the hash
algorithms. HashForge is not affiliated with or endorsed by OALabs, cxiao,
Vector 35, Mandiant, Rapid7, the Metasploit project or the authors named
above.

## License

HashForge contains no third-party code and no third-party data files; the
known-answer constants in the tests are credited under [Prior art](#prior-art).
The Binary Ninja stub used by the tests (`tests/fake_binaryninja`) follows only
the names, parameter names and enum values of the Binary Ninja Python API (MIT
License, Copyright (c) Vector 35 Inc.) and contains no code from it. HashForge
is not affiliated with Vector 35 or Microsoft. Binary Ninja is a trademark of
Vector 35 Inc.; Windows is a trademark of Microsoft Corporation.

MIT, see [LICENSE](LICENSE).

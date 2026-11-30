# Bundled data provenance

## exports.json.gz

- Content: exported function and data names (identifiers only) of 67 Windows
  system DLLs, stored as gzip-compressed JSON in the `hashforge-exports`
  format (module name to sorted list of export names).
- Size: 67 modules, 22,985 names, 117,929 bytes.
- Source: the export directories of the 64-bit DLLs in `C:\Windows\System32`
  of Windows 11 build 10.0.26300. No code, resources or other file content is
  included; ordinal-only exports have no name and are absent.
- Generator: `tools/gen_corpus.py` (uses the package's own PE export parser),
  run with Python 3.14.6:

  ```
  python tools/gen_corpus.py --dll-dir C:\Windows\System32 --output <package>/data/exports.json.gz
  ```

  The module list is `DEFAULT_MODULES` in that script. The JSON document is
  deterministic for identical input DLLs; the compressed bytes also depend on
  the zlib implementation of the Python build (zlib-ng in Python 3.14), so
  compare the decompressed content when reproducing the file. Other Windows
  builds produce slightly different name sets.
- SHA-256 of the shipped file:
  `880ab8f7b0869f78046495cda345f4403c3455cd0002850a11c55f2bcb8e4bc1`
- SHA-256 of the decompressed JSON (500,594 bytes):
  `6b6328ca7615ed0d2e3c575ef2bc9cbbeff3b0927fe8953a6c2b57ab96221648`

API hashes are not stored. They are computed when the plugin first needs
them, for the algorithms enabled in the settings.

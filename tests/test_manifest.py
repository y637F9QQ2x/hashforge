from __future__ import annotations

import codecs
import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL_TEXT = "Install via the Extension Manager (Plugins > Manage Extensions)."
# Attribution phrases that must never appear in the README; stored ROT13-encoded so this
# file does not contain them itself.
BANNED_README_PHRASES = tuple(
    codecs.decode(word, "rot13") for word in ("trarengrq jvgu", "pb-nhguberq-ol", "pynhqr", "naguebcvp")
)
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}


@pytest.fixture(scope="module")
def manifest():
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _license_text():
    with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as handle:
        return handle.read()


def _read_bytes(*parts):
    with open(os.path.join(ROOT, *parts), "rb") as handle:
        return handle.read()


def _readme():
    return _read_bytes("README.md").decode("utf-8")


def test_required_keys_and_types(manifest):
    for key, expected in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], expected), key
        assert not isinstance(manifest[key], bool), key
    assert manifest["pluginmetadataversion"] == 2


def test_name(manifest):
    name = manifest["name"]
    assert name == "HashForge"
    assert 0 < len(name) <= 64
    assert not any(word in name.lower() for word in FORBIDDEN_NAME_WORDS)


def test_type_api_and_platforms(manifest):
    assert manifest["type"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["type"] == ["helper"]
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == {"Darwin", "Linux", "Windows"}
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())
    assert all(text == INSTALL_TEXT for text in manifest["installinstructions"].values())


def test_descriptions(manifest):
    assert manifest["description"] == "Offline API-hash resolver with inline constant rendering"
    assert 0 < len(manifest["description"]) <= 256


def test_longdescription_is_accurate_markdown(manifest):
    # A non-empty longdescription is shown in the Extension Manager instead of the README,
    # whose relative links would not resolve there.
    from hashforge import plugin

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "## Features" in long and "## Usage" in long
    assert long.index("## Features") < long.index("## Usage")
    assert "Plugins > HashForge" in long and "Settings > HashForge" in long
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in long, name
    assert "HashForge ships no export names." in long
    assert "](" not in long  # no links: relative ones break in the Extension Manager
    assert "Kazuma Matsumoto" not in long and chr(13) not in long


def test_version(manifest):
    from hashforge import __version__

    version = manifest["version"]
    assert version == "1.0.6" == __version__
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version)
    assert len(version) <= 16


def test_author_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert len(manifest["author"]) <= 128
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["dependencies"] == {}


def test_license_matches_file(manifest):
    text = _license_text()
    assert manifest["license"] == {"name": "MIT", "text": text}
    assert text.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert "THE SOFTWARE IS PROVIDED \"AS IS\"" in text
    assert text.rstrip().endswith("SOFTWARE.")


def test_license_bytes_match_the_manifest_text():
    license_bytes = _read_bytes("LICENSE")
    raw = _read_bytes("plugin.json")
    assert b"\r" not in license_bytes and b"\r" not in raw
    assert json.loads(raw)["license"]["text"].encode("utf-8") == license_bytes


def test_plugin_json_formatting():
    raw = _read_bytes("plugin.json")
    assert not raw.startswith(b"\xef\xbb\xbf")
    document = json.loads(raw.decode("utf-8"))
    assert raw == (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def test_root_files_exist():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", "pyproject.toml", ".gitignore",
                 ".gitattributes", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name


def test_gitattributes():
    assert _read_bytes(".gitattributes") == b"* text=auto eol=lf\n"


def test_gitignore_entries():
    with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as handle:
        entries = set(handle.read().split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage", "htmlcov/"} <= entries


def test_pytest_configuration():
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        text = handle.read()
    assert text.splitlines()[0] == "# HashForge is a Binary Ninja plugin, not an installable Python distribution."
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text
    assert 'source = ["hashforge"]' in text and "branch = true" in text
    assert 'include = ["hashforge/core/*"]' in text and "fail_under = 90" in text
    assert "[project]" not in text


def test_ci_matrix():
    text = _read_bytes(".github", "workflows", "ci.yml").decode("utf-8")
    assert "os: [ubuntu-latest, windows-latest]" in text
    for os_name in ("ubuntu-latest", "windows-latest"):
        assert os_name in text, os_name
    assert "macos" not in text
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in text, version
    assert "python -m coverage run -m pytest tests/ -v" in text and "python -m coverage report" in text


def test_release_workflow_is_the_vector35_template():
    assert "Vector35/plugin_actions@v1" in _read_bytes(".github", "workflows", "release.yml").decode("utf-8")


def test_readme_license_section_and_no_byline():
    readme = _readme()
    assert "## License" in readme
    assert "MIT, see [LICENSE](LICENSE)." in readme
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme   # the name belongs in LICENSE and the author metadata only
    assert "y637F9QQ2x" not in readme
    lowered = readme.lower()
    assert not [phrase for phrase in BANNED_README_PHRASES if phrase in lowered]


def test_readme_credits_prior_art():
    readme = _readme()
    assert "## Prior art" in readme
    for name in ("OALabs/hashdb-ida", "cxiao/hashdb_bn", "OALabs/hashdb-bn", "mandiant/flare-ida",
                 "rapid7/metasploit-framework", "Stephen Fewer", "Daniel J. Bernstein", "Landon Curt Noll",
                 "Ozan Yigit", "Bob Jenkins"):
        assert name in readme, name
    for license_name in ("BSD-3-Clause", "Apache-2.0", "public domain"):
        assert license_name in readme, license_name
    assert "No code from these projects is used; this implementation follows the public" in readme
    assert "not affiliated with or endorsed by" in readme
    assert readme.index("## Prior art") < readme.index("## License")
    prior_art = readme[readme.index("## Prior art"):readme.index("## License")].lower()
    for claim in ("first tool", "only tool", "the only", "best", "better", "faster", "superior"):
        assert claim not in prior_art, claim


def test_readme_states_that_no_corpus_or_data_is_shipped():
    readme = _readme()
    assert "It ships no export names of its own" in readme
    assert "HashForge ships no export-name corpus" in readme  # Limitations
    assert "HashForge contains no third-party code and no third-party data files" in readme
    for stale in ("data/exports.json.gz", "PROVENANCE.md", "gen_corpus", "bundled.py", "67 Windows DLLs (22,985"):
        assert stale not in readme, stale
    assert not os.path.exists(os.path.join(ROOT, "hashforge", "data"))


def test_readme_documents_opt_in_test_variables():
    readme = _readme()
    assert "HASHFORGE_REAL_BINARIES" in readme
    assert "BN_INSTALL_DIR" in readme

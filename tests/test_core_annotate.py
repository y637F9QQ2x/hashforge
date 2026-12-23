from __future__ import annotations

import pytest

from hashforge.core import annotate as N
from hashforge.core.annotate import (
    MARKER,
    ConstantRef,
    ResolvedRef,
    comment_line,
    identify_report,
    inline_label,
    merge_comment,
    resolution_report,
    resolve_refs,
    strip_comment,
    table_report,
)
from hashforge.core.corpus import CorpusBuilder
from hashforge.core.resolver import Match, Resolver
from hashforge.core.scanner import TableEntry, TableHit
from hashforge.core.solver import Identification

LLA = Match("ror13_additive", "kernel32.dll!LoadLibraryA")
GPA = Match("ror13", "kernel32.dll!GetProcAddress")


def test_comment_line_format():
    assert comment_line(0x0726774C, [LLA]) == (
        "[HashForge] 0x0726774c = kernel32.dll!LoadLibraryA (ror13_additive)"
    )
    many = [Match("a", f"m.dll!f{i}") for i in range(6)]
    line = comment_line(1, many, xor_key=0xAB)
    assert line.endswith("(+2 more) [xor 0x000000ab]")
    assert line.count("|") == 3
    with pytest.raises(ValueError):
        comment_line(1, [])


def test_merge_comment_preserves_user_text_and_replaces_own_line():
    first = comment_line(0x0726774C, [LLA])
    assert merge_comment(None, first) == first
    assert merge_comment("", first) == first
    merged = merge_comment("analyst note\nsecond line", first)
    assert merged == "analyst note\nsecond line\n" + first
    updated = comment_line(0x0726774C, [LLA, GPA])
    assert merge_comment(merged, updated) == "analyst note\nsecond line\n" + updated
    other = comment_line(0x7802F749, [GPA])
    both = merge_comment(merged, other)
    assert both.splitlines()[-2:] == [first, other]
    assert merge_comment(both, other) == both
    duplicated = first + "\n" + first
    assert merge_comment(duplicated, first) == first
    with pytest.raises(ValueError):
        merge_comment("x", "not ours")


def test_strip_comment():
    text = merge_comment("keep me", comment_line(1, [LLA]))
    assert strip_comment(text) == "keep me"
    assert strip_comment(comment_line(1, [LLA])) == ""
    assert strip_comment(None) == ""
    assert strip_comment("no hashforge here") == "no hashforge here"
    assert MARKER == "[HashForge]"


@pytest.mark.parametrize("text", ["a\r\nb\n", "a\x1cb", "a b", "plain", "a\n", "\n", "a\n\nb", "x\r", "a\x0bb\x0cc\x85d"])
def test_merge_and_strip_keep_the_analysts_text_exactly(text):
    line = comment_line(0x0726774C, [LLA])
    merged = merge_comment(text, line)
    assert line in merged.split("\n")
    assert strip_comment(merged) == text
    assert strip_comment(text) == text
    assert strip_comment(merge_comment(merged, comment_line(0x7802F749, [GPA]))) == text


def test_merge_comment_keeps_a_trailing_newline_last():
    line = comment_line(1, [LLA])
    assert merge_comment("note\n", line) == "note\n" + line + "\n"
    assert merge_comment("\n", line) == "\n" + line + "\n"


def test_inline_label():
    assert inline_label([LLA]) == "kernel32!LoadLibraryA"
    assert inline_label([Match("x", "ws2_32.drv!connect")]) == "ws2_32.drv!connect"
    assert inline_label([Match("x", "bare")]) == "bare"
    assert inline_label([LLA, Match("ror13", "kernelbase.dll!LoadLibraryA"), LLA]) == "kernel32!LoadLibraryA (+1)"
    assert inline_label([Match("x", "m.dll!a*/b\x01\u00e9")]) == "m!a*_/b??"
    with pytest.raises(ValueError):
        inline_label([])


def test_resolve_refs_deduplicates_and_drops_misses():
    lookup = CorpusBuilder([("kernel32.dll", ["LoadLibraryA"])], ["ror13_additive"]).build_lookup()
    resolver = Resolver(lookup)
    refs = [
        ConstantRef(0x401000, 0x0726774C, 0x401000, "f"),
        ConstantRef(0x401000, 0x0726774C, 0x401000, "f", source="il"),
        ConstantRef(0x401010, 0x12345678, 0x401000, "f"),
        ConstantRef(0x401020, 0x0726774C, 0x401000, "f"),
    ]
    resolved = resolve_refs(refs, resolver)
    assert [item.ref.address for item in resolved] == [0x401000, 0x401020]
    assert resolved[0].matches == (Match("ror13_additive", "kernel32.dll!LoadLibraryA"),)


def test_resolution_report(monkeypatch):
    rows = [ResolvedRef(ConstantRef(0x1000 + i, 0x0726774C, 0x1000, "pipe|name"), (LLA, GPA)) for i in range(3)]
    report = resolution_report("Title", rows)
    assert report.startswith("# Title\n")
    assert "3 constant(s) resolved." in report
    assert "| 0x1000 | pipe\\|name | 0x0726774c | kernel32.dll!LoadLibraryA (+1) | ror13_additive |" in report
    monkeypatch.setattr(N, "MAX_REPORT_ROWS", 2)
    assert "1 more row(s) not shown." in resolution_report("Title", rows)
    assert "| Address" not in resolution_report("Empty", [])


def test_report_cells_escape_markdown_from_the_binary():
    hostile = ConstantRef(0x1000, 0x0726774C, 0x1000, "[Click](https://e.example/x)<b>&amp;")
    report = resolution_report("Title", [ResolvedRef(hostile, (Match("a`b", "m.dll![x]\r\ny"),))])
    row = next(line for line in report.splitlines() if line.startswith("| 0x1000 "))
    cell = row.split(" | ")[1]
    assert cell == "\\[Click\\](https://e.example/x)\\<b\\>\\&amp;"
    assert "[" not in cell.replace("\\[", "")
    assert "| m.dll!\\[x\\]  y | a\\`b |" in row
    assert N._cell("kernel32.dll!LoadLibraryA") == "kernel32.dll!LoadLibraryA"
    assert N._cell("ror13_additive") == "ror13_additive"
    assert N._cell("back\\slash") == "back\\\\slash"


def test_table_report(monkeypatch):
    entries = tuple(TableEntry(4 * i, i, "ror13", f"k.dll!f{i}") for i in range(5))
    hit = TableHit(offset=8, count=5, entries=entries, word_size=4)
    report = table_report("Tables", [(0x402000, hit)])
    assert "| 0x402008 | 5 | 4 | ror13 | k.dll!f0, k.dll!f1, k.dll!f2, ... |" in report
    short = TableHit(offset=0, count=3, entries=entries[:3], word_size=8)
    assert "k.dll!f2 |" in table_report("Tables", [(0, short)])
    monkeypatch.setattr(N, "MAX_REPORT_ROWS", 1)
    assert "1 more table(s) not shown." in table_report("Tables", [(0, hit), (0, short)])
    assert "0 table(s) found." in table_report("None", [])


def test_identify_report():
    pairs = [("LoadLibraryA", 0xEC0E4E8E)]
    report = identify_report(pairs, [Identification("ror13", "plain"), Identification("ror7_add", "ror", 7)])
    assert "- `LoadLibraryA` = 0xec0e4e8e" in report
    assert "| ror13 | plain |  | ror13 |" in report
    assert "| ror7_add | ror | 7 |" in report
    xor_report = identify_report(pairs * 2, [Identification("djb2", "xor", 0x10)])
    assert "| djb2 | xor | 0x00000010 | djb2 ^ 0x00000010 |" in xor_report
    none = identify_report(pairs, [])
    assert "No algorithm explains all samples." in none and "at least two samples" in none
    assert "at least two" not in identify_report(pairs * 2, [])


def test_annotations_count_matches_beyond_the_resolver_cap():
    from hashforge.core.corpus import CorpusLookup

    labels = [f"m{i}.dll!f{i}" for i in range(20)]
    lookup = CorpusLookup(("a",), labels, [(0x55555555, 0, i) for i in range(20)])
    matches = Resolver(lookup, max_matches=8).resolve(0x55555555)
    assert len(matches) == 8
    assert comment_line(0x55555555, matches).endswith(" (+16 more)")
    assert inline_label(matches).endswith(" (+19)")
    row = ResolvedRef(ConstantRef(0x401000, 0x55555555, "f"), matches)
    assert " (+19) |" in resolution_report("R", [row])
    # an uncapped tuple is counted as it is
    assert comment_line(0x55555555, matches[:6]).endswith(" (+2 more)")


def test_table_report_says_at_least_when_truncated():
    hit = TableHit(0, 3, tuple(TableEntry(4 * i, 0x10000 + i, "a", f"k.dll!f{i}") for i in range(3)), 4)
    assert "at least 1 table(s) found" in table_report("Tables", [(0, hit)], truncated=True)
    assert "at least" not in table_report("Tables", [(0, hit)])


def test_identify_report_lists_custom_algorithm_entries():
    pairs = [("LoadLibraryA", 0xEC0E4E8E)]
    report = identify_report(pairs, [Identification("ror13", "plain"), Identification("ror7_add", "ror", 7)])
    assert "Entries for the `hashforge.customAlgorithms` setting:" in report
    assert "- `ror7_add: h = ror(h, 7) + c;`" in report
    assert "customAlgorithms" not in identify_report(pairs, [Identification("ror13", "plain")])


def test_algorithm_counts_and_the_per_algorithm_section():
    rows = [
        ResolvedRef(ConstantRef(0x1000, 1), (Match("ror13", "a.dll!x"), Match("ror13", "b.dll!x"), Match("crc32", "a.dll!y"))),
        ResolvedRef(ConstantRef(0x1004, 2), (Match("ror13", "a.dll!z"),)),
        ResolvedRef(ConstantRef(0x1008, 3), (Match("djb2", "a.dll!w"),)),
    ]
    assert N.algorithm_counts(rows) == [("ror13", 2), ("crc32", 1), ("djb2", 1)]
    assert N.algorithm_counts([]) == []
    report = resolution_report("R", rows)
    section = report[report.index("## Constants per algorithm"):]
    assert "| ror13 | 2 |" in section and "| crc32 | 1 |" in section and "| djb2 | 1 |" in section
    assert section.index("ror13") < section.index("crc32") < section.index("djb2")
    assert "## Constants per algorithm" not in resolution_report("Empty", [])
    hostile = [ResolvedRef(ConstantRef(0x1000, 1), (Match("a|b", "m.dll!x"),))]
    assert "| a\\|b | 1 |" in resolution_report("R", hostile)


def test_lookup_report(monkeypatch):
    matches = [("ror13", "kernel32.dll!LoadLibraryA"), ("ror13", "kernelbase.dll!LoadLibraryA"), ("x|y", "m.dll![z]")]
    report = N.lookup_report(0xEC0E4E8E, matches)
    assert report.startswith("# HashForge lookup of 0xec0e4e8e\n")
    assert "3 match(es)." in report and "XOR key" not in report
    assert "| kernelbase.dll!LoadLibraryA | ror13 |" in report
    assert "| m.dll!\\[z\\] | x\\|y |" in report
    keyed = N.lookup_report(0x11111111, [], xor_key=0x01010101)
    assert "Looked up as 0x10101010 (XOR key 0x01010101)." in keyed and "0 match(es)." in keyed
    assert "| Name" not in keyed
    monkeypatch.setattr(N, "MAX_REPORT_ROWS", 2)
    assert "1 more match(es) not shown." in N.lookup_report(1, matches)


def test_corpus_report(monkeypatch):
    modules = [("kernel32.dll", ["A", "B"]), ("w|s.dll", ["C"])]
    report = N.corpus_report(modules, "/home/u/bn/hashforge/user`exports.json.gz")
    assert "Stored in `/home/u/bn/hashforge/userexports.json.gz`." in report
    assert "2 module(s), 3 export name(s)." in report
    assert "| kernel32.dll | 2 |" in report and "| w\\|s.dll | 1 |" in report
    empty = N.corpus_report([])
    assert "Stored in" not in empty and "0 module(s), 0 export name(s)." in empty and "| Module" not in empty
    monkeypatch.setattr(N, "MAX_REPORT_ROWS", 1)
    assert "1 more module(s) not shown." in N.corpus_report(modules)


def test_algorithm_counts_include_the_algorithms_past_the_match_cap():
    from hashforge.core.corpus import CorpusLookup
    from hashforge.core.resolver import Matches

    # 12 matches: 8 x "a" fill the cap, "b" and "c" are only in the matches left out
    algorithms = ("a", "b", "c")
    entries = [(0x55555555, 0, i) for i in range(8)] + [(0x55555555, 1, 8), (0x55555555, 2, 9), (0x55555555, 2, 10)]
    lookup = CorpusLookup(algorithms, [f"m.dll!f{i}" for i in range(11)], entries)
    matches = Resolver(lookup, max_matches=8).resolve(0x55555555)
    assert matches.capped and {match.algorithm for match in matches} == {"a"}
    assert matches.algorithms == ("a", "b", "c")
    rows = [ResolvedRef(ConstantRef(0x1000, 0x55555555), matches)]
    assert N.algorithm_counts(rows) == [("a", 1), ("b", 1), ("c", 1)]
    section = resolution_report("R", rows).split("## Constants per algorithm", 1)[1]
    assert "| b | 1 |" in section and "| c | 1 |" in section
    # a hand-built capped tuple names the extra algorithms; the shown ones are always kept
    assert Matches([Match("x", "m.dll!f")], total=5, algorithms=["y"]).algorithms == ("x", "y")
    assert Matches([Match("x", "m.dll!f")]).algorithms == ("x",)


def test_lookup_report_marks_filtered_matches():
    matches = [("ror13", "kernel32.dll!LoadLibraryA")]
    report = N.lookup_report(0x1234, matches, filtered="0x00001234 is below the minimum value 0x00010000")
    assert "1 match(es)." in report and "| kernel32.dll!LoadLibraryA | ror13 |" in report
    assert "Filtered: 0x00001234 is below the minimum value 0x00010000; these matches are not reported" in report
    assert "Filtered" not in N.lookup_report(0x1234, matches)
    assert "Filtered" not in N.lookup_report(0x1234, [], filtered="ignored")

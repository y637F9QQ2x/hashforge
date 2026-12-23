"""Text produced for the analyst: comments, inline labels and reports.

Everything here is pure string manipulation so it can be tested without
Binary Ninja.  HashForge comment lines always start with :data:`MARKER`;
:func:`merge_comment` and :func:`strip_comment` only ever touch such lines and
leave the analyst's own comment text untouched (lines are split on ``\n``
only, so other line breaks and a trailing newline are kept as they are).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from .corpus import split_label
from .resolver import Match, Resolver, total_labels, total_matches
from .scanner import TableHit
from .solver import Identification

__all__ = [
    "MARKER",
    "ConstantRef",
    "ResolvedRef",
    "resolve_refs",
    "comment_line",
    "merge_comment",
    "strip_comment",
    "inline_label",
    "resolution_report",
    "table_report",
    "identify_report",
    "algorithm_counts",
    "lookup_report",
    "corpus_report",
    "MAX_REPORT_ROWS",
]

MARKER = "[HashForge]"
MAX_COMMENT_MATCHES = 4
MAX_REPORT_ROWS = 2000


@dataclass(frozen=True)
class ConstantRef:
    """A constant operand found in the binary."""

    address: int
    value: int
    function_start: Optional[int] = None
    function_name: str = ""
    operand: Optional[int] = None
    source: str = "disassembly"


@dataclass(frozen=True)
class ResolvedRef:
    ref: ConstantRef
    matches: Tuple[Match, ...]


def resolve_refs(refs: Iterable[ConstantRef], resolver: Resolver) -> List[ResolvedRef]:
    """Resolve each distinct ``(address, value)`` once, keeping first-seen order."""
    seen = set()
    resolved: List[ResolvedRef] = []
    for ref in refs:
        key = (ref.address, ref.value)
        if key in seen:
            continue
        seen.add(key)
        matches = resolver.resolve(ref.value)
        if matches:
            resolved.append(ResolvedRef(ref, matches))
    return resolved


def _prefix(value: int) -> str:
    return f"{MARKER} 0x{value:08x} "


def comment_line(value: int, matches: Sequence[Match], xor_key: int = 0) -> str:
    """``[HashForge] 0x0726774c = kernel32.dll!LoadLibraryA (ror13_additive)``."""
    if not matches:
        raise ValueError("comment_line needs at least one match")
    shown = list(matches[:MAX_COMMENT_MATCHES])
    text = _prefix(value) + "= " + " | ".join(f"{match.label} ({match.algorithm})" for match in shown)
    total = total_matches(matches)  # counts the matches the resolver's cap left out
    if total > len(shown):
        text += f" (+{total - len(shown)} more)"
    if xor_key:
        text += f" [xor 0x{xor_key:08x}]"
    return text


def _lines(text: Optional[str]) -> List[str]:
    return text.split("\n") if text else []


def merge_comment(existing: Optional[str], line: str) -> str:
    """Insert ``line`` into ``existing``, replacing an older line for the same value."""
    if not line.startswith(MARKER):
        raise ValueError("only HashForge lines can be merged")
    prefix = line.split("=", 1)[0]
    output: List[str] = []
    replaced = False
    for current in _lines(existing):
        if current.startswith(prefix):
            if not replaced:
                output.append(line)
                replaced = True
            continue
        output.append(current)
    if not replaced:
        if output and output[-1] == "":
            output.insert(len(output) - 1, line)  # keep the comment's trailing newline last
        else:
            output.append(line)
    return "\n".join(output)


def strip_comment(existing: Optional[str]) -> str:
    """Remove every HashForge line, keeping the rest of the comment exactly as it was."""
    return "\n".join(line for line in _lines(existing) if not line.startswith(MARKER))


def _sanitize_inline(text: str) -> str:
    cleaned = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in text)
    return cleaned.replace("*/", "*_/")


def inline_label(matches: Sequence[Match]) -> str:
    """Compact label shown next to the constant, e.g. ``kernel32!LoadLibraryA``."""
    if not matches:
        raise ValueError("inline_label needs at least one match")
    module, export = split_label(matches[0].label)
    if module.endswith(".dll"):
        module = module[:-4]
    text = f"{module}!{export}" if module else export
    distinct = total_labels(matches)
    if distinct > 1:
        text += f" (+{distinct - 1})"
    return _sanitize_inline(text)


# Line breaks become spaces; ASCII punctuation that starts Markdown links, images,
# autolinks, raw HTML, entities, code spans or table cells is backslash-escaped
# (CommonMark allows escaping any ASCII punctuation), so names taken from the
# binary or from a shared database are shown literally.
_CELL_ESCAPES = str.maketrans({"\r": " ", "\n": " ", **{ch: "\\" + ch for ch in "\\`[]<>&|"}})


def _cell(text: str) -> str:
    return text.translate(_CELL_ESCAPES)


def resolution_report(title: str, rows: Sequence[ResolvedRef]) -> str:
    """Markdown table of resolved constants."""
    lines = [f"# {_cell(title)}", "", f"{len(rows)} constant(s) resolved.", ""]
    if rows:
        lines += ["| Address | Function | Value | Name | Algorithm |", "|---|---|---|---|---|"]
        for row in rows[:MAX_REPORT_ROWS]:
            first = row.matches[0]
            total = total_matches(row.matches)
            extra = f" (+{total - 1})" if total > 1 else ""
            lines.append(
                f"| 0x{row.ref.address:x} | {_cell(row.ref.function_name)} | 0x{row.ref.value:08x} | "
                f"{_cell(first.label)}{extra} | {_cell(first.algorithm)} |"
            )
        if len(rows) > MAX_REPORT_ROWS:
            lines += ["", f"{len(rows) - MAX_REPORT_ROWS} more row(s) not shown."]
        # Real samples nearly always use one algorithm; hits spread thinly over many
        # algorithms suggest coincidental matches.
        lines += ["", "## Constants per algorithm", "", "| Algorithm | Constants |", "|---|---|"]
        lines += [f"| {_cell(algorithm)} | {count} |" for algorithm, count in algorithm_counts(rows)]
    return "\n".join(lines) + "\n"


def table_report(title: str, hits: Sequence[Tuple[int, TableHit]], truncated: bool = False) -> str:
    """Markdown table of hash tables; ``hits`` pairs each hit with its base address.

    ``truncated`` says the scan stopped at a limit, so the count is a lower bound.
    """
    found = f"at least {len(hits)} table(s) found (the scan stopped at a limit)." if truncated else f"{len(hits)} table(s) found."
    lines = [f"# {_cell(title)}", "", found, ""]
    if hits:
        lines += ["| Address | Entries | Word | Algorithms | First names |", "|---|---|---|---|---|"]
        for base, hit in hits[:MAX_REPORT_ROWS]:
            names = ", ".join(entry.name for entry in hit.entries[:3])
            if hit.count > 3:
                names += ", ..."
            lines.append(
                f"| 0x{base + hit.offset:x} | {hit.count} | {hit.word_size} | "
                f"{_cell(', '.join(hit.algorithms))} | {_cell(names)} |"
            )
        if len(hits) > MAX_REPORT_ROWS:
            lines += ["", f"{len(hits) - MAX_REPORT_ROWS} more table(s) not shown."]
    return "\n".join(lines) + "\n"


def algorithm_counts(rows: Sequence[ResolvedRef]) -> List[Tuple[str, int]]:
    """Constants per algorithm (counted once per algorithm that explains them), most hits first.

    A :class:`Matches` tuple cut to the resolver's match cap still names the
    algorithms of the matches it left out, so they are counted too.
    """
    counts: dict = {}
    for row in rows:
        shown = [match.algorithm for match in row.matches]
        for algorithm in dict.fromkeys(shown + list(getattr(row.matches, "algorithms", ()))):
            counts[algorithm] = counts.get(algorithm, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def lookup_report(value: int, matches: Sequence[Tuple[str, str]], xor_key: int = 0, filtered: str = "") -> str:
    """Markdown list of every ``(algorithm, label)`` pair a value resolves to (no cap but the row limit).

    ``filtered`` names the policy (minimum value, ignored sentinel) that keeps
    the listed matches from being reported when resolving.
    """
    lines = [f"# HashForge lookup of 0x{value:08x}", ""]
    if xor_key:
        lines += [f"Looked up as 0x{value ^ xor_key:08x} (XOR key 0x{xor_key:08x}).", ""]
    lines += [f"{len(matches)} match(es).", ""]
    if matches and filtered:
        lines += [f"Filtered: {_cell(filtered)}; these matches are not reported when resolving.", ""]
    if matches:
        lines += ["| Name | Algorithm |", "|---|---|"]
        lines += [f"| {_cell(label)} | {_cell(algorithm)} |" for algorithm, label in matches[:MAX_REPORT_ROWS]]
        if len(matches) > MAX_REPORT_ROWS:
            lines += ["", f"{len(matches) - MAX_REPORT_ROWS} more match(es) not shown."]
    return "\n".join(lines) + "\n"


def corpus_report(modules: Sequence[Tuple[str, Sequence[str]]], location: str = "") -> str:
    """Markdown summary of the user corpus: modules and their export-name counts."""
    names = sum(len(exports) for _, exports in modules)
    lines = ["# HashForge user corpus", ""]
    if location:
        lines += [f"Stored in `{location.replace('`', '')}`.", ""]
    lines += [f"{len(modules)} module(s), {names} export name(s).", ""]
    if modules:
        lines += ["| Module | Export names |", "|---|---|"]
        lines += [f"| {_cell(module)} | {len(exports)} |" for module, exports in modules[:MAX_REPORT_ROWS]]
        if len(modules) > MAX_REPORT_ROWS:
            lines += ["", f"{len(modules) - MAX_REPORT_ROWS} more module(s) not shown."]
    return "\n".join(lines) + "\n"


def identify_report(pairs: Sequence[Tuple[str, int]], results: Sequence[Identification]) -> str:
    """Markdown summary of an algorithm identification run."""
    lines = ["# HashForge algorithm identification", "", "Samples:", ""]
    lines += [f"- `{_cell(name)}` = 0x{value:08x}" for name, value in pairs]
    lines.append("")
    if not results:
        lines.append("No algorithm explains all samples.")
        if len(pairs) < 2:
            lines.append("XOR and additive keys need at least two samples.")
    else:
        lines += ["| Algorithm | Method | Key | Description |", "|---|---|---|---|"]
        for result in results:
            key = f"0x{result.key:08x}" if result.method in ("xor", "add") else (str(result.key) if result.method == "ror" else "")
            lines.append(f"| {_cell(result.algorithm)} | {result.method} | {key} | {_cell(result.describe())} |")
        entries = [entry for entry in (result.custom_algorithm() for result in results) if entry]
        if entries:
            lines += ["", "Entries for the `hashforge.customAlgorithms` setting:", ""]
            lines += [f"- `{entry}`" for entry in entries]
    return "\n".join(lines) + "\n"

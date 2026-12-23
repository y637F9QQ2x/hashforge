"""Recover the parameters of an obfuscated API hash from known samples.

Given one or more ``(api_name, observed_hash)`` pairs, the solvers find

* a 32-bit XOR key (``observed = algo(name) ^ key``) - :func:`xor_key_solve`,
* a 32-bit additive key (``observed = algo(name) + key``) - :func:`add_key_solve`,
* the rotation count of a ``h = ror(h, n) + c`` hash - :func:`rotation_solve`,

and :func:`identify` tries every algorithm with all three ideas at once.  Its
rotation search also covers ``h = ror(h, n) ^ c``, the ASCII upper-cased and
UTF-16LE forms of the name and a hashed NUL terminator, and offers a
``hashforge.customAlgorithms`` entry for every rotation hash it finds.

A sample name of the form ``module!export`` carries its module: the
module-dependent algorithms (``ror13_additive``) hash both parts and every
other algorithm hashes the export part.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .algorithms import MASK32, TRANSFORMS, Algorithm, HashInput, as_bytes, ror_n, rotate_right_32
from .errors import HashForgeError

__all__ = [
    "Pair",
    "Identification",
    "xor_key_solve",
    "add_key_solve",
    "rotation_solve",
    "rotation_hash",
    "split_sample",
    "identify",
    "ROTATION_COMBINES",
    "ROTATION_TRANSFORMS",
]

Pair = Tuple[HashInput, int]
NameHash = Callable[[bytes], int]

#: How a rotation hash folds in each byte: ``h = ror(h, n) + c`` or ``h = ror(h, n) ^ c``.
ROTATION_COMBINES: Tuple[str, ...] = ("add", "xor")
#: Name forms tried by the rotation search; each is one the custom-algorithm setting
#: can express with a name suffix (raw, ``_upper``, ``_wide``).
ROTATION_TRANSFORMS: Tuple[str, ...] = ("", "upper", "wide")


def _observed(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MASK32:
        raise ValueError("observed hash values must be integers in [0, 0xFFFFFFFF]")
    return value


def _key_solve(pairs: Sequence[Pair], algo_fn: NameHash, combine: Callable[[int, int], int],
               derive: Callable[[int, int], int]) -> Optional[int]:
    if not pairs:
        return None
    first_name, first_observed = pairs[0]
    key = derive(_observed(first_observed), algo_fn(as_bytes(first_name)) & MASK32)
    for name, observed in pairs[1:]:
        if combine(algo_fn(as_bytes(name)) & MASK32, key) != _observed(observed):
            return None
    return key


def xor_key_solve(pairs: Sequence[Pair], algo_fn: NameHash) -> Optional[int]:
    """Find ``key`` such that ``algo_fn(name) ^ key == observed`` for every pair.

    The candidate comes from the first pair and is verified on the others, so
    a single pair always "solves"; supply at least two pairs to get a
    meaningful answer.  Returns None when no single key fits all pairs.
    """
    return _key_solve(pairs, algo_fn, lambda h, k: h ^ k, lambda observed, h: observed ^ h)


def add_key_solve(pairs: Sequence[Pair], algo_fn: NameHash) -> Optional[int]:
    """Find ``key`` such that ``(algo_fn(name) + key) & 0xFFFFFFFF == observed`` for every pair."""
    return _key_solve(
        pairs,
        algo_fn,
        lambda h, k: (h + k) & MASK32,
        lambda observed, h: (observed - h) & MASK32,
    )


def rotation_solve(hash_val: int, name: HashInput) -> List[int]:
    """Return every rotation ``n`` in 1..31 for which ``h = ror32(h, n) + c`` yields ``hash_val``.

    ``ror32(h, n)`` equals ``rol32(h, 32 - n)``, so left-rotating variants are
    covered as well (rol 19 shows up as 13, for example).
    """
    target = _observed(hash_val)
    data = as_bytes(name)
    return [n for n in range(1, 32) if ror_n(data, n) == target]


def rotation_hash(data: bytes, n: int, combine: str = "add", terminator: int = 0) -> int:
    """``h = ror32(h, n) + c`` (``^ c`` for ``combine="xor"``) over ``data`` and ``terminator`` zero bytes."""
    n &= 31
    left = (32 - n) & 31
    h = 0
    if combine == "xor":
        for c in data:
            h = (((h >> n) | (h << left)) & MASK32) ^ c
    else:
        for c in data:
            h = ((((h >> n) | (h << left)) & MASK32) + c) & MASK32
    # a zero byte only rotates: ror(h, n) + 0 == ror(h, n) ^ 0 == ror(h, n)
    return rotate_right_32(h, n * terminator) if terminator else h


def split_sample(name: HashInput) -> Tuple[bytes, Optional[bytes]]:
    """``(export, module)`` of a sample name; ``module`` is None without a ``module!`` prefix."""
    data = as_bytes(name)
    module, separator, export = data.partition(b"!")
    if separator and module.strip() and export:
        return export, module
    return data, None


def _terminator_bytes(transform: str) -> int:
    return 2 if transform == "wide" else 1


@dataclass(frozen=True)
class Identification:
    """One way of explaining the observed hashes.

    ``method`` is ``"plain"`` (no key), ``"xor"``, ``"add"`` or ``"ror"``
    (generic rotation hash; ``key`` holds the rotation count).  For ``"ror"``
    results ``combine`` is ``"add"`` or ``"xor"``, ``transform`` the name form
    (``""``, ``"upper"`` or ``"wide"``) and ``terminator`` tells whether the
    NUL terminator is hashed too.
    """

    algorithm: str
    method: str
    key: int = 0
    combine: str = "add"
    transform: str = ""
    terminator: bool = False

    def describe(self) -> str:
        if self.method == "plain":
            return self.algorithm
        if self.method == "ror":
            operator = "^" if self.combine == "xor" else "+"
            details = []
            if self.transform == "upper":
                details.append("ASCII upper-cased name")
            elif self.transform == "wide":
                details.append("UTF-16LE name")
            if self.terminator:
                details.append("NUL terminator included")
            extra = ", " + ", ".join(details) if details else ""
            return f"{self.algorithm} (h = ror(h, {self.key}) {operator} c{extra})"
        operator = "^" if self.method == "xor" else "+"
        return f"{self.algorithm} {operator} 0x{self.key:08x}"

    def custom_algorithm(self) -> Optional[str]:
        """A ``hashforge.customAlgorithms`` entry that reproduces a ``"ror"`` result, else None.

        The name's ``_upper`` or ``_wide`` suffix selects the name form, and a
        hashed terminator becomes a ``final`` rotation (zero bytes only rotate).
        """
        if self.method != "ror":
            return None
        operator = "^" if self.combine == "xor" else "+"
        program = f"h = ror(h, {self.key}) {operator} c;"
        if self.terminator:
            program += f" final h = ror(h, {(self.key * _terminator_bytes(self.transform)) % 32});"
        return f"{self.algorithm}: {program}"


def _rotation_name(n: int, combine: str, transform: str, terminator: bool) -> str:
    name = f"ror{n}_{combine}"
    if terminator:
        name += "_nul"
    if transform:
        name += "_" + transform  # the suffix makes a custom algorithm hash the same name form
    return name


def identify(pairs: Sequence[Pair], algorithms: Iterable[Algorithm]) -> List[Identification]:
    """Explain ``pairs`` with every algorithm in ``algorithms``.

    Plain matches are reported for any number of pairs.  XOR and additive keys
    need at least two pairs (one pair fits every algorithm trivially) and are
    only reported when the algorithm does not already match without a key.
    Module-dependent algorithms are used only when every sample is written as
    ``module!export``; the other algorithms hash the export part of such a
    sample.  The rotation search (see the module docstring) runs last.
    """
    samples = [(split_sample(name), _observed(value)) for name, value in pairs]
    if not samples:
        return []
    checked = [(export, observed) for (export, _), observed in samples]
    with_modules = all(module is not None for (_, module), _ in samples)
    results: List[Identification] = []
    for algorithm in algorithms:
        if algorithm.uses_module and not with_modules:
            continue
        try:
            if algorithm.uses_module:
                computed = [algorithm.hash(export, module or b"") for (export, module), _ in samples]
            else:
                hasher = algorithm.name_hasher()
                computed = [hasher(name) for name, _ in checked]
        except HashForgeError:
            continue
        if all(h == observed for h, (_, observed) in zip(computed, checked)):
            results.append(Identification(algorithm.name, "plain"))
            continue
        if len(checked) < 2:
            continue
        xor_key = computed[0] ^ checked[0][1]
        if all((h ^ xor_key) == observed for h, (_, observed) in zip(computed, checked)):
            results.append(Identification(algorithm.name, "xor", xor_key))
        add_key = (checked[0][1] - computed[0]) & MASK32
        if all(((h + add_key) & MASK32) == observed for h, (_, observed) in zip(computed, checked)):
            results.append(Identification(algorithm.name, "add", add_key))
    plain = {result.algorithm for result in results if result.method == "plain"}
    results.extend(_identify_rotations(checked, plain))
    return results


def _identify_rotations(checked: Sequence[Tuple[bytes, int]], plain: Iterable[str]) -> List[Identification]:
    """Rotation hashes over every combine, name form and terminator choice that fit all samples.

    The first variant (``+ c``, raw name, no terminator) keeps the
    ``ror<n>_add`` name; a variant that a plain built-in already explains
    (``ror13``, ``ror13_upper``, ``ror13_wide``) is not repeated.
    """
    explained = set(plain)
    found: List[Identification] = []
    for terminator in (False, True):
        for transform in ROTATION_TRANSFORMS:
            forms = [(TRANSFORMS[transform](name), observed) for name, observed in checked]
            extra = _terminator_bytes(transform) if terminator else 0
            first_data, first_value = forms[0]
            for combine in ROTATION_COMBINES:
                for n in range(1, 32):
                    if terminator and not (n * extra) % 32:
                        continue  # the terminator rotates by a multiple of 32: same as without it
                    if rotation_hash(first_data, n, combine, extra) != first_value:
                        continue
                    if not terminator and combine == "add":
                        if f"ror{n}" + (f"_{transform}" if transform else "") in explained:
                            continue  # already explained by the named built-in
                    name = _rotation_name(n, combine, transform, terminator)
                    if name in explained:
                        continue  # an algorithm with this name (e.g. a custom one) already matched
                    if all(rotation_hash(data, n, combine, extra) == value for data, value in forms[1:]):
                        found.append(Identification(name, "ror", n, combine, transform, terminator))
    return found

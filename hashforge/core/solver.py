"""Recover the parameters of an obfuscated API hash from known samples.

Given one or more ``(api_name, observed_hash)`` pairs, the solvers find

* a 32-bit XOR key (``observed = algo(name) ^ key``) - :func:`xor_key_solve`,
* a 32-bit additive key (``observed = algo(name) + key``) - :func:`add_key_solve`,
* the rotation count of a ``h = ror(h, n) + c`` hash - :func:`rotation_solve`,

and :func:`identify` tries every algorithm with all three ideas at once.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .algorithms import MASK32, Algorithm, HashInput, as_bytes, ror_n
from .errors import HashForgeError

__all__ = ["Pair", "Identification", "xor_key_solve", "add_key_solve", "rotation_solve", "identify"]

Pair = Tuple[HashInput, int]
NameHash = Callable[[bytes], int]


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


@dataclass(frozen=True)
class Identification:
    """One way of explaining the observed hashes.

    ``method`` is ``"plain"`` (no key), ``"xor"``, ``"add"`` or ``"ror"``
    (generic rotate/add hash; ``key`` holds the rotation count).
    """

    algorithm: str
    method: str
    key: int = 0

    def describe(self) -> str:
        if self.method == "plain":
            return self.algorithm
        if self.method == "ror":
            return f"ror{self.key}_add (h = ror(h, {self.key}) + c)"
        operator = "^" if self.method == "xor" else "+"
        return f"{self.algorithm} {operator} 0x{self.key:08x}"


def identify(pairs: Sequence[Pair], algorithms: Iterable[Algorithm]) -> List[Identification]:
    """Explain ``pairs`` with every algorithm in ``algorithms``.

    Plain matches are reported for any number of pairs.  XOR and additive keys
    need at least two pairs (one pair fits every algorithm trivially) and are
    only reported when the algorithm does not already match without a key.
    Module-dependent algorithms are skipped because the pairs carry no module.
    """
    checked = [(as_bytes(name), _observed(value)) for name, value in pairs]
    if not checked:
        return []
    results: List[Identification] = []
    for algorithm in algorithms:
        if algorithm.uses_module:
            continue
        try:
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
    first_name, first_value = checked[0]
    for n in rotation_solve(first_value, first_name):
        if f"ror{n}" in plain:
            continue  # already explained by the named built-in (ror13)
        if all(ror_n(name, n) == observed for name, observed in checked[1:]):
            results.append(Identification(f"ror{n}_add", "ror", n))
    return results

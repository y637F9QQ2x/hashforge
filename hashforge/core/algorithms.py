"""Pure 32-bit API-name hash functions and the built-in algorithm registry.

Every hash function accepts ``bytes``-like data or ``str`` and returns an
unsigned 32-bit integer.  ``str`` input is encoded as UTF-8 for the plain and
``_upper`` variants and as UTF-16LE for the ``_wide`` variants.  ``bytes``
input is used as-is; the ``_wide`` variants zero-extend each byte to a UTF-16LE
code unit, which is what code calling ``MultiByteToWideChar`` on an ASCII name
produces.

The ``_upper`` variants upper-case ASCII letters only (``bytes.upper``), which
matches the ``sub al, 0x20`` style normalisation found in shellcode and avoids
locale-dependent Unicode case mapping.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Optional, Tuple, Union

from .errors import HashForgeError

__all__ = [
    "MASK32",
    "HashInput",
    "HashFunction",
    "Algorithm",
    "rotate_right_32",
    "rotate_left_32",
    "as_bytes",
    "upper_ascii",
    "widen",
    "ror_n",
    "ror13",
    "ror13_upper",
    "ror13_wide",
    "block_api_module_bytes",
    "ror13_additive",
    "crc32",
    "crc32_upper",
    "crc32_wide",
    "djb2",
    "djb2_upper",
    "djb2_wide",
    "fnv1_32",
    "fnv1_32_upper",
    "fnv1_32_wide",
    "fnv1a_32",
    "fnv1a_32_upper",
    "fnv1a_32_wide",
    "sdbm",
    "sdbm_upper",
    "sdbm_wide",
    "jenkins_oaat",
    "jenkins_oaat_upper",
    "jenkins_oaat_wide",
    "BUILTIN_ALGORITHMS",
    "algorithm_names",
    "get_algorithm",
    "make_algorithm",
    "TRANSFORMS",
]

MASK32 = 0xFFFFFFFF

HashInput = Union[bytes, bytearray, memoryview, str]
HashFunction = Callable[[bytes], int]

_FNV32_OFFSET = 2166136261
_FNV32_PRIME = 16777619


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def rotate_right_32(val: int, n: int) -> int:
    """Rotate the low 32 bits of ``val`` right by ``n`` (taken modulo 32)."""
    n &= 31
    val &= MASK32
    return ((val >> n) | (val << (32 - n))) & MASK32


def rotate_left_32(val: int, n: int) -> int:
    """Rotate the low 32 bits of ``val`` left by ``n`` (taken modulo 32)."""
    return rotate_right_32(val, 32 - (n & 31))


def as_bytes(data: HashInput) -> bytes:
    """Return ``data`` as ``bytes`` (``str`` is encoded as UTF-8)."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"hash input must be bytes-like or str, not {type(data).__name__}")


def upper_ascii(data: HashInput) -> bytes:
    """Upper-case ASCII letters only; other bytes are unchanged."""
    return as_bytes(data).upper()


def widen(data: HashInput) -> bytes:
    """Encode ``data`` as UTF-16LE (bytes are zero-extended code units)."""
    if isinstance(data, str):
        return data.encode("utf-16-le")
    return as_bytes(data).decode("latin-1").encode("utf-16-le")


# ---------------------------------------------------------------------------
# base algorithms
# ---------------------------------------------------------------------------

def ror_n(data: HashInput, n: int) -> int:
    """Generic rotate-right/add hash: ``h = ror32(h, n) + c`` for each byte."""
    n &= 31
    left = (32 - n) & 31
    h = 0
    for c in as_bytes(data):
        h = ((((h >> n) | (h << left)) & MASK32) + c) & MASK32
    return h


def ror13(data: HashInput) -> int:
    """Classic shellcode hash: ``h = ror32(h, 13) + c`` over every byte (no terminator)."""
    h = 0
    for c in as_bytes(data):
        h = ((((h >> 13) | (h << 19)) & MASK32) + c) & MASK32
    return h


def block_api_module_bytes(module: HashInput) -> bytes:
    """Return the module-name bytes exactly as Metasploit ``block_api`` hashes them.

    ``block_api`` walks ``BaseDllName`` (UTF-16LE) for ``MaximumLength`` bytes,
    i.e. including the two-byte terminator, and subtracts 0x20 from every byte
    that compares at or above ``'a'``.  The comparison is signed, so only bytes
    0x61-0x7F are changed.
    """
    wide = widen(module) + b"\x00\x00"
    return bytes((b - 0x20) if 0x61 <= b <= 0x7F else b for b in wide)


def ror13_additive(name: HashInput, module: HashInput) -> int:
    """Metasploit ``block_api`` hash: ``ror13(module) + ror13(name)``.

    The module part is :func:`block_api_module_bytes` (upper-cased UTF-16LE plus
    terminator) and the function name is hashed including its NUL terminator,
    which reproduces the constants used by Metasploit payloads, e.g.
    ``ror13_additive("LoadLibraryA", "kernel32.dll") == 0x0726774C``.  It is
    written from the published description of the hash; no Metasploit code is
    used.
    """
    return (ror13(block_api_module_bytes(module)) + ror13(as_bytes(name) + b"\x00")) & MASK32


def crc32(data: HashInput, xor_out: int = 0) -> int:
    """Standard CRC-32 (zlib/IEEE 802.3) of ``data`` XOR ``xor_out``."""
    if not isinstance(xor_out, int) or isinstance(xor_out, bool) or not 0 <= xor_out <= MASK32:
        raise ValueError("xor_out must be an integer in [0, 0xFFFFFFFF]")
    return (zlib.crc32(as_bytes(data)) ^ xor_out) & MASK32


def djb2(data: HashInput) -> int:
    """Bernstein's djb2: ``h = h * 33 + c`` starting from 5381."""
    h = 5381
    for b in as_bytes(data):
        h = ((h * 33) + b) & MASK32
    return h


def fnv1_32(data: HashInput) -> int:
    """FNV-1 32-bit: multiply by the FNV prime, then XOR the byte."""
    h = _FNV32_OFFSET
    for b in as_bytes(data):
        h = ((h * _FNV32_PRIME) & MASK32) ^ b
    return h


def fnv1a_32(data: HashInput) -> int:
    """FNV-1a 32-bit: XOR the byte, then multiply by the FNV prime."""
    h = _FNV32_OFFSET
    for b in as_bytes(data):
        h = ((h ^ b) * _FNV32_PRIME) & MASK32
    return h


def sdbm(data: HashInput) -> int:
    """sdbm: ``h = c + (h << 6) + (h << 16) - h`` (equivalently ``h * 65599 + c``)."""
    h = 0
    for b in as_bytes(data):
        h = (b + (h << 6) + (h << 16) - h) & MASK32
    return h


def jenkins_oaat(data: HashInput) -> int:
    """Bob Jenkins' one-at-a-time hash."""
    h = 0
    for b in as_bytes(data):
        h = (h + b) & MASK32
        h = (h + (h << 10)) & MASK32
        h ^= h >> 6
    h = (h + (h << 3)) & MASK32
    h ^= h >> 11
    h = (h + (h << 15)) & MASK32
    return h


# ---------------------------------------------------------------------------
# _upper / _wide variants
# ---------------------------------------------------------------------------

def ror13_upper(data: HashInput) -> int:
    return ror13(upper_ascii(data))


def ror13_wide(data: HashInput) -> int:
    return ror13(widen(data))


def crc32_upper(data: HashInput, xor_out: int = 0) -> int:
    return crc32(upper_ascii(data), xor_out)


def crc32_wide(data: HashInput, xor_out: int = 0) -> int:
    return crc32(widen(data), xor_out)


def djb2_upper(data: HashInput) -> int:
    return djb2(upper_ascii(data))


def djb2_wide(data: HashInput) -> int:
    return djb2(widen(data))


def fnv1_32_upper(data: HashInput) -> int:
    return fnv1_32(upper_ascii(data))


def fnv1_32_wide(data: HashInput) -> int:
    return fnv1_32(widen(data))


def fnv1a_32_upper(data: HashInput) -> int:
    return fnv1a_32(upper_ascii(data))


def fnv1a_32_wide(data: HashInput) -> int:
    return fnv1a_32(widen(data))


def sdbm_upper(data: HashInput) -> int:
    return sdbm(upper_ascii(data))


def sdbm_wide(data: HashInput) -> int:
    return sdbm(widen(data))


def jenkins_oaat_upper(data: HashInput) -> int:
    return jenkins_oaat(upper_ascii(data))


def jenkins_oaat_wide(data: HashInput) -> int:
    return jenkins_oaat(widen(data))


# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------

TRANSFORMS: Dict[str, Callable[[HashInput], bytes]] = {
    "": as_bytes,
    "upper": upper_ascii,
    "wide": widen,
}


@dataclass(frozen=True)
class Algorithm:
    """A named hash algorithm usable by the corpus builder and the solvers.

    ``func`` hashes a single (already transformed) name.  Algorithms whose
    value depends on the module name too (``ror13_additive``) set
    ``module_func`` instead.
    """

    name: str
    description: str
    func: Optional[Callable[[bytes], int]] = None
    module_func: Optional[Callable[[bytes, HashInput], int]] = None
    transform: str = ""
    builtin: bool = False
    _transform_fn: Callable[[HashInput], bytes] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if (self.func is None) == (self.module_func is None):
            raise ValueError("exactly one of func or module_func must be provided")
        if self.transform not in TRANSFORMS:
            raise ValueError(f"unknown transform {self.transform!r}")
        object.__setattr__(self, "_transform_fn", TRANSFORMS[self.transform])

    @property
    def uses_module(self) -> bool:
        return self.module_func is not None

    def hash(self, name: HashInput, module: HashInput = b"") -> int:
        """Hash ``name`` (and ``module`` for module-dependent algorithms).

        A ``str`` module name is passed through unchanged so that UTF-16LE
        widening sees the real characters rather than their UTF-8 bytes.
        """
        if self.module_func is not None:
            module_arg = module if isinstance(module, str) else as_bytes(module)
            return self.module_func(as_bytes(name), module_arg) & MASK32
        assert self.func is not None
        return self.func(self._transform_fn(name)) & MASK32

    def name_hasher(self) -> Callable[[bytes], int]:
        """Return a single-argument callable hashing an untransformed name.

        Module-dependent algorithms cannot be reduced to one argument and raise
        :class:`HashForgeError`.
        """
        if self.module_func is not None:
            raise HashForgeError(f"algorithm {self.name!r} also needs the module name")
        func = self.func
        transform = self._transform_fn
        assert func is not None
        return lambda data: func(transform(data)) & MASK32


def make_algorithm(name: str, func: Callable[[bytes], int], description: str = "", transform: str = "") -> Algorithm:
    """Create a non-built-in single-input algorithm (used for DSL programs)."""
    return Algorithm(name=name, description=description or name, func=func, transform=transform)


def _builtin(name: str, description: str, func: Callable[[bytes], int], transform: str = "") -> Algorithm:
    return Algorithm(name=name, description=description, func=func, transform=transform, builtin=True)


def _family(base: str, description: str, func: Callable[[bytes], int]) -> Tuple[Algorithm, ...]:
    return (
        _builtin(base, description, func),
        _builtin(base + "_upper", description + " (ASCII upper-cased input)", func, "upper"),
        _builtin(base + "_wide", description + " (UTF-16LE input)", func, "wide"),
    )


def _registry(algorithms: Iterable[Algorithm]) -> Dict[str, Algorithm]:
    result: Dict[str, Algorithm] = {}
    for algorithm in algorithms:
        result[algorithm.name] = algorithm
    return result


BUILTIN_ALGORITHMS: Dict[str, Algorithm] = _registry(
    (
        *_family("ror13", "ROR-13 additive hash", ror13),
        Algorithm(
            name="ror13_additive",
            description="Metasploit block_api: ror13(module) + ror13(function)",
            module_func=ror13_additive,
            builtin=True,
        ),
        *_family("crc32", "CRC-32 (zlib)", lambda data: zlib.crc32(data) & MASK32),
        *_family("djb2", "djb2 (h * 33 + c, seed 5381)", djb2),
        *_family("fnv1_32", "FNV-1 32-bit", fnv1_32),
        *_family("fnv1a_32", "FNV-1a 32-bit", fnv1a_32),
        *_family("sdbm", "sdbm (h * 65599 + c)", sdbm),
        *_family("jenkins_oaat", "Jenkins one-at-a-time", jenkins_oaat),
    )
)


def algorithm_names() -> Tuple[str, ...]:
    """Names of the built-in algorithms in registry order."""
    return tuple(BUILTIN_ALGORITHMS)


def get_algorithm(name: str) -> Algorithm:
    """Look up a built-in algorithm by name."""
    try:
        return BUILTIN_ALGORITHMS[name]
    except KeyError:
        raise HashForgeError(f"unknown hash algorithm {name!r}") from None

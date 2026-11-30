from __future__ import annotations

import random
import re
import string

import pytest

from hashforge.core import algorithms as A
from hashforge.core import dsl
from hashforge.core.dsl import DSLProgram, compile_program, tokenize
from hashforge.core.errors import DSLError, ParseError

MASK = 0xFFFFFFFF

PROGRAMS = {
    "ror13": ("h = ror(h, 13) + c;", A.ror13),
    "djb2": ("init 5381; h = h * 33 + c;", A.djb2),
    "sdbm": ("h = c + shl(h, 6) + shl(h, 16) - h;", A.sdbm),
    "fnv1": ("init 0x811c9dc5\nh = (h * 16777619) ^ c;", A.fnv1_32),
    "fnv1a": ("init 2166136261; h = (h ^ c) * 0x01000193;", A.fnv1a_32),
    "jenkins": (
        """
        # Bob Jenkins' one-at-a-time hash
        h = h + c;
        h = h + shl(h, 10);
        h = h ^ shr(h, 6);
        final h = h + shl(h, 3);
        final h = h ^ shr(h, 11);
        final h = h + shl(h, 15);
        """,
        A.jenkins_oaat,
    ),
    "rol19": ("h = rol(h, 19) + c;", A.ror13),  # rol 19 == ror 13
}


def _inputs(seed: int, count: int = 150):
    rng = random.Random(seed)
    for _ in range(count):
        yield bytes(rng.randrange(256) for _ in range(rng.randrange(0, 40)))


@pytest.mark.parametrize("name", sorted(PROGRAMS))
def test_programs_match_builtin_algorithms(name):
    source, reference = PROGRAMS[name]
    program = compile_program(source)
    assert program(b"LoadLibraryA") == reference(b"LoadLibraryA")
    for data in _inputs(sum(map(ord, name))):
        assert program.hash(data) == reference(data)


def test_tokenizer_kinds_and_positions():
    tokens = tokenize("init 0x10;\n h = rol(h, 0b101) ^ c; # comment\nfinal h = ~h;")
    kinds = [token.kind for token in tokens]
    assert kinds == [
        "INIT", "INT", "SEMI",
        "IDENT", "EQ", "FUNC", "LPAREN", "IDENT", "COMMA", "INT", "RPAREN", "OP", "IDENT", "SEMI",
        "FINAL", "IDENT", "EQ", "OP", "IDENT", "SEMI", "EOF",
    ]
    assert tokens[1].value == 16 and tokens[9].value == 5
    assert tokens[3].where() == "2:2"
    assert tokens[14].line == 3


@pytest.mark.parametrize(
    "expr, expected",
    [
        ("c + 2 * 3", lambda c: c + 6),
        ("1 | 2 ^ 3 & 4", lambda c: 3),
        ("(1 | 2) ^ 3", lambda c: 0),
        ("c - 1 - 1", lambda c: (c - 2) & MASK),
        ("-c", lambda c: (-c) & MASK),
        ("~c", lambda c: c ^ MASK),
        ("~-c", lambda c: (c - 1) & MASK),
        ("shl(c, 33)", lambda c: (c << 1) & MASK),
        ("shr(0x80000000, 31)", lambda c: 1),
        ("ror(1, 1)", lambda c: 0x80000000),
        ("rol(0x80000000, 1)", lambda c: 1),
        ("0xFFFFFFFF + c + 1", lambda c: c),
        ("c * 0x10000 * 0x10000", lambda c: 0),
    ],
)
def test_expression_semantics(expr, expected):
    program = compile_program(f"h = {expr};")
    for c in (0, 1, 7, 255):
        assert program(bytes([c])) == expected(c) & MASK


def test_state_carries_between_bytes_and_init_is_optional():
    program = compile_program("h = h + c;")
    assert program(b"\x01\x02\x03") == 6
    assert program.init == 0
    assert compile_program("init 7 h = h + c;")(b"") == 7
    assert compile_program("init 7; h = h;").final == ()


def test_step_accounting_and_limit():
    program = compile_program("h = h * 33 + c;")
    assert program.body_cost == 5
    assert program.steps_for(10) == 50
    limit = dsl.DEFAULT_MAX_STEPS // program.body_cost
    assert isinstance(program(b"a" * limit), int)
    with pytest.raises(DSLError, match="step limit"):
        program(b"a" * (limit + 1))
    small = compile_program("h = c; final h = h + 1;", max_steps=5)
    assert small.final_cost == 3
    assert small(b"ab") == ord("b") + 1
    with pytest.raises(DSLError):
        small(b"abc")


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "10"])
def test_invalid_max_steps(bad):
    with pytest.raises(DSLError):
        compile_program("h = c;", max_steps=bad)  # type: ignore[arg-type]


def test_hash_input_types():
    program = compile_program("h = h + c;")
    assert program("ab") == program(b"ab") == program(bytearray(b"ab")) == program(memoryview(b"ab"))
    with pytest.raises(DSLError):
        program(12)  # type: ignore[arg-type]
    with pytest.raises(DSLError):
        program("a" + chr(0xD800))  # lone surrogate: not encodable


def test_direct_construction_validates():
    with pytest.raises(DSLError):
        DSLProgram(source="", init=1 << 32, body=(("c",),), final=())
    deep = ("c",)
    for _ in range(dsl.MAX_AST_DEPTH):
        deep = ("not", deep)
    with pytest.raises(DSLError, match="deeper"):
        DSLProgram(source="", init=0, body=(deep,), final=())


@pytest.mark.parametrize(
    "source, message",
    [
        ("", "at least one"),
        ("init 5;", "at least one"),
        ("final h = h;", "at least one"),
        ("h = c", "';'"),
        ("h = (c;", "')'"),
        ("h = rol(c);", "','"),
        ("h = rol c;", "'('"),
        ("h = ;", "operand"),
        ("h c;", "'='"),
        ("c = h;", "start of a statement"),
        ("h = c; init 1; init 2;", "duplicate"),
        ("init h;", "integer after 'init'"),
        ("final h = c;", "not available"),
        ("h = x;", "unknown identifier"),
        ("h = c $ 1;", "unexpected character"),
        ("h = 0x;", "malformed"),
        ("h = 0b2;", "malformed"),
        ("h = 12ab;", "malformed"),
        ("h = 0x1g;", "malformed"),
        ("h = 0x100000000;", "32 bits"),
        ("h = 4294967296;", "32 bits"),
        ("h = 0x" + "0" * 40 + ";", "too long"),
        ("h = " + "a" * 40 + ";", "too long"),
        ("h = c +;", "operand"),
        ("h = \u0661;", "unexpected character"),
    ],
)
def test_rejected_programs(source, message):
    with pytest.raises(DSLError, match=re.escape(message)):
        compile_program(source)


def test_hard_caps():
    with pytest.raises(DSLError, match="longer than"):
        compile_program("h = c;" + " " * dsl.MAX_SOURCE_LENGTH)
    with pytest.raises(DSLError, match="tokens"):
        tokenize("c;" * (dsl.MAX_TOKENS // 2 + 1))
    with pytest.raises(DSLError, match="nesting"):
        compile_program("h = " + "(" * 40 + "c" + ")" * 40 + ";")
    with pytest.raises(DSLError, match="nesting"):
        compile_program("h = " + "~" * (dsl.MAX_DEPTH + 1) + "c;")
    with pytest.raises(DSLError, match="deeper"):
        compile_program("h = c" + " + c" * (dsl.MAX_AST_DEPTH + 1) + ";")
    with pytest.raises(DSLError, match="statements"):
        compile_program("h = c;" * (dsl.MAX_STATEMENTS + 1))
    with pytest.raises(DSLError):
        tokenize(b"h = c;")  # type: ignore[arg-type]


def test_moderate_nesting_is_accepted():
    program = compile_program("h = " + "(" * 8 + "c + 1" + ")" * 8 + ";")
    assert program(b"\x01") == 2
    chain = compile_program("h = c" + " + c" * 100 + ";")
    assert chain(b"\x02") == 202


def test_dsl_error_is_a_parse_error():
    assert issubclass(DSLError, ParseError)


# --------------------------------------------------------------------------- fuzzing

_ALPHABET = "hc ()+-^&|~*;=,#\n\t" + string.digits + "xXbB" + "initfalrolshr" + "abz_$@!{}[]'\"\\\u00e9"
_TOKENS = ["h", "c", "=", ";", "(", ")", ",", "+", "-", "^", "&", "|", "~", "*", "init", "final",
           "rol", "ror", "shl", "shr", "0x1f", "5381", "0b1011", "13", "4294967295", "#x\n"]


def _check_program(source: str, rng: random.Random) -> None:
    try:
        program = compile_program(source)
    except DSLError:
        return
    data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 64)))
    try:
        value = program(data)
    except DSLError:
        return
    assert isinstance(value, int) and 0 <= value <= MASK


def test_fuzz_random_characters():
    rng = random.Random(0xD51)
    for _ in range(2500):
        source = "".join(rng.choice(_ALPHABET) for _ in range(rng.randrange(0, 80)))
        _check_program(source, rng)


def test_fuzz_random_token_streams():
    rng = random.Random(0xD52)
    for _ in range(2500):
        source = " ".join(rng.choice(_TOKENS) for _ in range(rng.randrange(0, 40)))
        _check_program(source, rng)


def test_fuzz_mutated_valid_programs():
    rng = random.Random(0xD53)
    seeds = [source for source, _ in PROGRAMS.values()]
    accepted = 0
    for _ in range(2500):
        chars = list(rng.choice(seeds))
        for _ in range(rng.randrange(1, 4)):
            position = rng.randrange(len(chars) + 1)
            action = rng.randrange(3)
            if action == 0 and chars:
                del chars[min(position, len(chars) - 1)]
            elif action == 1:
                chars.insert(position, rng.choice(_ALPHABET))
            elif chars:
                chars[min(position, len(chars) - 1)] = rng.choice(_ALPHABET)
        source = "".join(chars)
        try:
            compile_program(source)
            accepted += 1
        except DSLError:
            pass
        _check_program(source, rng)
    assert accepted > 0  # the mutator also produces valid programs

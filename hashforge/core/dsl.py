"""A small, safe language for describing custom 32-bit name hashes.

Programs never reach ``eval``/``exec``: source text is tokenized and parsed by
hand into an AST, which is compiled into nested closures performing masked
32-bit arithmetic.  The language has no loops, branches or user-defined calls,
so the cost of hashing a name is exactly ``len(name) * body_cost + final_cost``
AST-node evaluations; that number is checked against the step limit (10000 by
default) before any work is done.

Grammar::

    program     = { statement } ;
    statement   = "init" INT [ ";" ]                 (initial value of h, default 0)
                | "h" "=" expr ";"                   (runs once per input byte)
                | "final" "h" "=" expr ";"           (runs once after the last byte)
    expr        = xor_expr { "|" xor_expr } ;
    xor_expr    = and_expr { "^" and_expr } ;
    and_expr    = add_expr { "&" add_expr } ;
    add_expr    = mul_expr { ( "+" | "-" ) mul_expr } ;
    mul_expr    = unary { "*" unary } ;
    unary       = ( "~" | "-" ) unary | primary ;
    primary     = INT | "h" | "c" | FUNC "(" expr "," expr ")" | "(" expr ")" ;
    FUNC        = "rol" | "ror" | "shl" | "shr" ;
    INT         = decimal | "0x" hex-digits | "0b" binary-digits    (at most 0xFFFFFFFF)

``h`` is the running hash and ``c`` the current input byte (0-255); ``c`` is
not available in ``final`` statements.  All arithmetic wraps modulo 2**32.
Shift and rotate counts are taken modulo 32 (x86 semantics).  ``#`` starts a
comment that runs to the end of the line.

Example (djb2)::

    init 5381; h = h * 33 + c;
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from .algorithms import MASK32, HashInput, as_bytes, rotate_left_32, rotate_right_32
from .errors import DSLError

__all__ = [
    "Token",
    "DSLProgram",
    "tokenize",
    "compile_program",
    "MAX_SOURCE_LENGTH",
    "MAX_TOKENS",
    "MAX_DEPTH",
    "MAX_AST_DEPTH",
    "MAX_STATEMENTS",
    "DEFAULT_MAX_STEPS",
]

MAX_SOURCE_LENGTH = 4096
MAX_TOKENS = 2048
MAX_DEPTH = 64          # parser nesting (parentheses, unary chains, calls)
MAX_AST_DEPTH = 128     # depth of the resulting tree (long operator chains)
MAX_STATEMENTS = 64
MAX_LITERAL_LENGTH = 34
MAX_IDENT_LENGTH = 32
DEFAULT_MAX_STEPS = 10000

# Token kinds.
INT = "INT"
IDENT = "IDENT"
OP = "OP"
FUNC = "FUNC"
SEMI = "SEMI"
EQ = "EQ"
LPAREN = "LPAREN"
RPAREN = "RPAREN"
COMMA = "COMMA"
INIT = "INIT"
FINAL = "FINAL"
EOF = "EOF"

_IDENTS = frozenset({"h", "c"})
_FUNCS = frozenset({"rol", "ror", "shl", "shr"})
_OPERATORS = frozenset("+-^&|~*")
_PUNCT = {";": SEMI, "=": EQ, "(": LPAREN, ")": RPAREN, ",": COMMA}
_HEX = frozenset("0123456789abcdefABCDEF")
_BIN = frozenset("01")
_DEC = frozenset("0123456789")


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    value: int
    line: int
    column: int

    def where(self) -> str:
        return f"{self.line}:{self.column}"


def _is_ident_start(ch: str) -> bool:
    return ch == "_" or ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def _is_ident_char(ch: str) -> bool:
    return _is_ident_start(ch) or ("0" <= ch <= "9")


def tokenize(source: str) -> List[Token]:
    """Split ``source`` into tokens; raises :class:`DSLError` on any lexical error."""
    if not isinstance(source, str):
        raise DSLError("program source must be a string")
    if len(source) > MAX_SOURCE_LENGTH:
        raise DSLError(f"program is longer than {MAX_SOURCE_LENGTH} characters")
    tokens: List[Token] = []
    i = 0
    line = 1
    line_start = 0
    n = len(source)
    while i < n:
        ch = source[i]
        column = i - line_start + 1
        if ch == "\n":
            line += 1
            i += 1
            line_start = i
            continue
        if ch in " \t\r":
            i += 1
            continue
        if ch == "#":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if len(tokens) >= MAX_TOKENS:
            raise DSLError(f"program has more than {MAX_TOKENS} tokens")
        if "0" <= ch <= "9":
            start = i
            if ch == "0" and i + 1 < n and source[i + 1] in "xXbB":
                hexadecimal = source[i + 1] in "xX"
                digits = _HEX if hexadecimal else _BIN
                base = 16 if hexadecimal else 2
                i += 2
                digit_start = i
                while i < n and source[i] in digits:
                    i += 1
                if i == digit_start:
                    raise DSLError(f"malformed integer literal at {line}:{column}")
            else:
                base = 10
                digit_start = i
                while i < n and source[i] in _DEC:
                    i += 1
            if i < n and _is_ident_char(source[i]):
                raise DSLError(f"malformed integer literal at {line}:{column}")
            text = source[start:i]
            if len(text) > MAX_LITERAL_LENGTH:
                raise DSLError(f"integer literal too long at {line}:{column}")
            value = int(source[digit_start:i], base)
            if value > MASK32:
                raise DSLError(f"integer literal {text} at {line}:{column} does not fit in 32 bits")
            tokens.append(Token(INT, text, value, line, column))
            continue
        if _is_ident_start(ch):
            start = i
            while i < n and _is_ident_char(source[i]):
                i += 1
            word = source[start:i]
            if len(word) > MAX_IDENT_LENGTH:
                raise DSLError(f"identifier too long at {line}:{column}")
            if word in _IDENTS:
                kind = IDENT
            elif word in _FUNCS:
                kind = FUNC
            elif word == "init":
                kind = INIT
            elif word == "final":
                kind = FINAL
            else:
                raise DSLError(f"unknown identifier {word!r} at {line}:{column}")
            tokens.append(Token(kind, word, 0, line, column))
            continue
        if ch in _OPERATORS:
            tokens.append(Token(OP, ch, 0, line, column))
            i += 1
            continue
        if ch in _PUNCT:
            tokens.append(Token(_PUNCT[ch], ch, 0, line, column))
            i += 1
            continue
        raise DSLError(f"unexpected character {ch!r} at {line}:{column}")
    tokens.append(Token(EOF, "", 0, line, i - line_start + 1))
    return tokens


# AST nodes are plain tuples:
#   ("num", value) | ("h",) | ("c",) | ("not", x) | ("neg", x)
#   ("bin", op, a, b) | ("call", name, a, b)
Node = tuple


def _measure(node: Node) -> Tuple[int, int]:
    """Return ``(node_count, depth)`` of ``node`` without recursion."""
    count = 0
    deepest = 0
    stack = [(node, 1)]
    while stack:
        current, depth = stack.pop()
        count += 1
        if depth > deepest:
            deepest = depth
        kind = current[0]
        if kind in ("not", "neg"):
            stack.append((current[1], depth + 1))
        elif kind in ("bin", "call"):
            stack.append((current[2], depth + 1))
            stack.append((current[3], depth + 1))
    return count, deepest


class _Parser:
    def __init__(self, tokens: List[Token]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.depth = 0
        self.in_final = False

    def peek(self) -> Token:
        return self.tokens[self.pos]

    def advance(self) -> Token:
        token = self.tokens[self.pos]
        if token.kind != EOF:
            self.pos += 1
        return token

    def expect(self, kind: str, what: str) -> Token:
        token = self.peek()
        if token.kind != kind:
            shown = token.text or "end of program"
            raise DSLError(f"expected {what} but found {shown!r} at {token.where()}")
        return self.advance()

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise DSLError(f"expression nesting deeper than {MAX_DEPTH}")

    def leave(self) -> None:
        self.depth -= 1

    def parse_program(self) -> Tuple[Optional[int], List[Node], List[Node]]:
        init: Optional[int] = None
        body: List[Node] = []
        final: List[Node] = []
        statements = 0
        while self.peek().kind != EOF:
            statements += 1
            if statements > MAX_STATEMENTS:
                raise DSLError(f"program has more than {MAX_STATEMENTS} statements")
            token = self.peek()
            if token.kind == INIT:
                self.advance()
                literal = self.expect(INT, "an integer after 'init'")
                if init is not None:
                    raise DSLError(f"duplicate 'init' statement at {token.where()}")
                init = literal.value
                if self.peek().kind == SEMI:
                    self.advance()
            elif token.kind == FINAL:
                self.advance()
                self.in_final = True
                final.append(self.parse_assignment())
                self.in_final = False
            else:
                body.append(self.parse_assignment())
        return init, body, final

    def parse_assignment(self) -> Node:
        target = self.peek()
        if target.kind != IDENT or target.text != "h":
            shown = target.text or "end of program"
            raise DSLError(f"expected 'h' at the start of a statement but found {shown!r} at {target.where()}")
        self.advance()
        self.expect(EQ, "'='")
        expr = self.parse_expr()
        self.expect(SEMI, "';'")
        return expr

    def _binary(self, operators: str, operand: Callable[[], Node]) -> Node:
        self.enter()
        left = operand()
        while self.peek().kind == OP and self.peek().text in operators:
            op = self.advance().text
            right = operand()
            left = ("bin", op, left, right)
        self.leave()
        return left

    def parse_expr(self) -> Node:
        return self._binary("|", self.parse_xor)

    def parse_xor(self) -> Node:
        return self._binary("^", self.parse_and)

    def parse_and(self) -> Node:
        return self._binary("&", self.parse_add)

    def parse_add(self) -> Node:
        return self._binary("+-", self.parse_mul)

    def parse_mul(self) -> Node:
        return self._binary("*", self.parse_unary)

    def parse_unary(self) -> Node:
        token = self.peek()
        if token.kind == OP and token.text in "~-":
            self.advance()
            self.enter()
            operand = self.parse_unary()
            self.leave()
            return ("not" if token.text == "~" else "neg", operand)
        return self.parse_primary()

    def parse_primary(self) -> Node:
        token = self.peek()
        if token.kind == INT:
            self.advance()
            return ("num", token.value)
        if token.kind == IDENT:
            self.advance()
            if token.text == "c" and self.in_final:
                raise DSLError(f"'c' is not available in final statements ({token.where()})")
            return (token.text,)
        if token.kind == FUNC:
            self.advance()
            self.expect(LPAREN, f"'(' after {token.text}")
            self.enter()
            first = self.parse_expr()
            self.expect(COMMA, "','")
            second = self.parse_expr()
            self.leave()
            self.expect(RPAREN, "')'")
            return ("call", token.text, first, second)
        if token.kind == LPAREN:
            self.advance()
            self.enter()
            inner = self.parse_expr()
            self.leave()
            self.expect(RPAREN, "')'")
            return inner
        shown = token.text or "end of program"
        raise DSLError(f"expected an operand but found {shown!r} at {token.where()}")


Evaluator = Callable[[int, int], int]

_BINARY_OPS = {
    "+": lambda a, b: (a + b) & MASK32,
    "-": lambda a, b: (a - b) & MASK32,
    "*": lambda a, b: (a * b) & MASK32,
    "^": lambda a, b: a ^ b,
    "&": lambda a, b: a & b,
    "|": lambda a, b: a | b,
    "rol": rotate_left_32,
    "ror": rotate_right_32,
    "shl": lambda a, b: (a << (b & 31)) & MASK32,
    "shr": lambda a, b: a >> (b & 31),
}


def _compile(node: Node) -> Evaluator:
    kind = node[0]
    if kind == "num":
        constant = node[1]
        return lambda h, c: constant
    if kind == "h":
        return lambda h, c: h
    if kind == "c":
        return lambda h, c: c
    if kind == "not":
        inner = _compile(node[1])
        return lambda h, c: inner(h, c) ^ MASK32
    if kind == "neg":
        inner = _compile(node[1])
        return lambda h, c: (-inner(h, c)) & MASK32
    operation = _BINARY_OPS[node[1]]
    left = _compile(node[2])
    right = _compile(node[3])
    return lambda h, c: operation(left(h, c), right(h, c))


@dataclass(frozen=True)
class DSLProgram:
    """A compiled hash program.  Call :meth:`hash` (or the object itself) on a name."""

    source: str
    init: int
    body: Tuple[Node, ...]
    final: Tuple[Node, ...]
    max_steps: int = DEFAULT_MAX_STEPS
    body_cost: int = field(init=False)
    final_cost: int = field(init=False)
    _body_fns: Tuple[Evaluator, ...] = field(init=False, repr=False, compare=False)
    _final_fns: Tuple[Evaluator, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not 0 <= self.init <= MASK32:
            raise DSLError("init value must fit in 32 bits")
        costs = []
        for statement in self.body + self.final:
            count, depth = _measure(statement)
            if depth > MAX_AST_DEPTH:
                raise DSLError(f"expression is deeper than {MAX_AST_DEPTH} levels")
            costs.append(count)
        object.__setattr__(self, "body_cost", sum(costs[:len(self.body)]))
        object.__setattr__(self, "final_cost", sum(costs[len(self.body):]))
        object.__setattr__(self, "_body_fns", tuple(_compile(n) for n in self.body))
        object.__setattr__(self, "_final_fns", tuple(_compile(n) for n in self.final))

    def steps_for(self, length: int) -> int:
        """Exact number of AST-node evaluations needed for an input of ``length`` bytes."""
        return length * self.body_cost + self.final_cost

    def hash(self, data: HashInput) -> int:
        """Run the program over ``data`` and return the 32-bit result."""
        try:
            raw = as_bytes(data)
        except (TypeError, UnicodeEncodeError) as exc:
            raise DSLError(f"cannot hash this input: {exc}") from None
        steps = self.steps_for(len(raw))
        if steps > self.max_steps:
            raise DSLError(f"step limit exceeded: {steps} steps needed, limit is {self.max_steps}")
        h = self.init
        body = self._body_fns
        for c in raw:
            for fn in body:
                h = fn(h, c)
        for fn in self._final_fns:
            h = fn(h, 0)
        return h & MASK32

    __call__ = hash


def compile_program(source: str, *, max_steps: int = DEFAULT_MAX_STEPS) -> DSLProgram:
    """Tokenize, parse and validate ``source``; raises :class:`DSLError` on any problem."""
    if not isinstance(max_steps, int) or isinstance(max_steps, bool) or max_steps <= 0:
        raise DSLError("max_steps must be a positive integer")
    tokens = tokenize(source)
    init, body, final = _Parser(tokens).parse_program()
    if not body:
        raise DSLError("program needs at least one per-byte statement of the form 'h = <expr>;'")
    return DSLProgram(
        source=source,
        init=0 if init is None else init,
        body=tuple(body),
        final=tuple(final),
        max_steps=max_steps,
    )

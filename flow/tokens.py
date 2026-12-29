"""Token definitions for Flow v0.1."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto

from flow.errors import SourceSpan


class TokenKind(Enum):
    # Literals & identifiers
    INT = auto()
    FLOAT = auto()
    STRING = auto()
    IDENT = auto()

    # Keywords
    FN = auto()
    LET = auto()
    TYPE = auto()
    ENUM = auto()
    EXTERN = auto()
    MATCH = auto()
    IMPORT = auto()
    REQUIRE = auto()
    ENSURE = auto()
    IF = auto()
    ELSE = auto()
    TRUE = auto()
    FALSE = auto()

    # Punctuation / delimiters
    LPAREN = auto()
    RPAREN = auto()
    LBRACE = auto()
    RBRACE = auto()
    LBRACKET = auto()
    RBRACKET = auto()
    COMMA = auto()
    COLON = auto()
    DOT = auto()
    QUESTION = auto()

    # Operators
    ASSIGN = auto()       # =
    ARROW = auto()        # ->
    FAT_ARROW = auto()    # =>
    PIPE_OP = auto()      # |>
    PIPE = auto()         # |
    OR = auto()           # ||
    AND = auto()          # &&
    EQ = auto()           # ==
    NEQ = auto()          # !=
    LT = auto()           # <
    LTE = auto()          # <=
    GT = auto()           # >
    GTE = auto()          # >=
    PLUS = auto()         # +
    MINUS = auto()        # -
    STAR = auto()         # *
    SLASH = auto()        # /
    PERCENT = auto()      # %
    BANG = auto()         # !

    EOF = auto()


KEYWORDS: dict[str, TokenKind] = {
    "fn": TokenKind.FN,
    "let": TokenKind.LET,
    "type": TokenKind.TYPE,
    "enum": TokenKind.ENUM,
    "extern": TokenKind.EXTERN,
    "match": TokenKind.MATCH,
    "import": TokenKind.IMPORT,
    "require": TokenKind.REQUIRE,
    "ensure": TokenKind.ENSURE,
    "if": TokenKind.IF,
    "else": TokenKind.ELSE,
    "true": TokenKind.TRUE,
    "false": TokenKind.FALSE,
}


@dataclass(frozen=True)
class Token:
    """Single lexical token with span and preceding-newline flag."""

    kind: TokenKind
    lexeme: str
    span: SourceSpan
    has_newline_before: bool = False

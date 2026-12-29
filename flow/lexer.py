"""Lexer for Flow v0.1."""

from __future__ import annotations

from flow.errors import FlowError, SourceSpan
from flow.tokens import KEYWORDS, Token, TokenKind

SINGLE_CHAR_TOKENS: dict[str, TokenKind] = {
    "(": TokenKind.LPAREN,
    ")": TokenKind.RPAREN,
    "{": TokenKind.LBRACE,
    "}": TokenKind.RBRACE,
    "[": TokenKind.LBRACKET,
    "]": TokenKind.RBRACKET,
    ",": TokenKind.COMMA,
    ":": TokenKind.COLON,
    ".": TokenKind.DOT,
    "?": TokenKind.QUESTION,
    "+": TokenKind.PLUS,
    "*": TokenKind.STAR,
    "%": TokenKind.PERCENT,
}


class Lexer:
    """Converts Flow source text into a list of Tokens with SourceSpans."""

    def __init__(self, source: str, filename: str = "<input>") -> None:
        self.source = source
        self.filename = filename
        self.pos = 0
        self.line = 1
        self.col = 1
        self.saw_newline = False

    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        while not self._at_end():
            self._skip_whitespace_and_comments()
            if self._at_end():
                break
            tok = self._next_token()
            tokens.append(tok)
            self.saw_newline = False

        eof_span = SourceSpan(self.filename, self.line, self.col, self.line, self.col)
        tokens.append(Token(TokenKind.EOF, "", eof_span, self.saw_newline))
        return tokens

    def _at_end(self) -> bool:
        return self.pos >= len(self.source)

    def _peek(self, offset: int = 0) -> str:
        idx = self.pos + offset
        if idx >= len(self.source):
            return ""
        return self.source[idx]

    def _advance(self) -> str:
        ch = self.source[self.pos]
        self.pos += 1
        if ch == "\n":
            self.line += 1
            self.col = 1
            self.saw_newline = True
        else:
            self.col += 1
        return ch

    def _span_from(self, start_line: int, start_col: int) -> SourceSpan:
        return SourceSpan(self.filename, start_line, start_col, self.line, self.col)

    def _skip_whitespace_and_comments(self) -> None:
        while not self._at_end():
            ch = self._peek()
            if ch in (" ", "\t", "\r", "\n"):
                self._advance()
            elif ch == "/" and self._peek(1) == "/":
                while not self._at_end() and self._peek() != "\n":
                    self._advance()
            elif ch == "/" and self._peek(1) == "*":
                start_line, start_col = self.line, self.col
                self._advance()
                self._advance()
                while not self._at_end() and not (self._peek() == "*" and self._peek(1) == "/"):
                    self._advance()
                if self._at_end():
                    raise FlowError(
                        kind="LexError",
                        code="E001",
                        message="Unterminated block comment",
                        span=SourceSpan(self.filename, start_line, start_col, self.line, self.col),
                        hint="Close the block comment with '*/'.",
                    )
                self._advance()
                self._advance()
            else:
                break

    def _next_token(self) -> Token:
        start_line, start_col = self.line, self.col
        nl = self.saw_newline
        ch = self._peek()

        if ch == '"':
            return self._lex_string(start_line, start_col, nl)
        if ch.isdigit():
            return self._lex_number(start_line, start_col, nl)
        if ch.isalpha() or ch == "_":
            return self._lex_ident(start_line, start_col, nl)

        if ch in SINGLE_CHAR_TOKENS:
            self._advance()
            return Token(SINGLE_CHAR_TOKENS[ch], ch, self._span_from(start_line, start_col), nl)

        two = ch + self._peek(1)
        two_char_map = {
            "->": TokenKind.ARROW,
            "=>": TokenKind.FAT_ARROW,
            "|>": TokenKind.PIPE_OP,
            "||": TokenKind.OR,
            "&&": TokenKind.AND,
            "==": TokenKind.EQ,
            "!=": TokenKind.NEQ,
            "<=": TokenKind.LTE,
            ">=": TokenKind.GTE,
        }
        if two in two_char_map:
            self._advance()
            self._advance()
            return Token(two_char_map[two], two, self._span_from(start_line, start_col), nl)

        one_char_ops = {
            "=": TokenKind.ASSIGN,
            "|": TokenKind.PIPE,
            "<": TokenKind.LT,
            ">": TokenKind.GT,
            "-": TokenKind.MINUS,
            "/": TokenKind.SLASH,
            "!": TokenKind.BANG,
        }
        if ch in one_char_ops:
            self._advance()
            return Token(one_char_ops[ch], ch, self._span_from(start_line, start_col), nl)

        self._advance()
        raise FlowError(
            kind="LexError",
            code="E002",
            message=f"Unexpected character {ch!r}",
            span=self._span_from(start_line, start_col),
            hint="Remove or replace the invalid character.",
        )

    def _lex_string(self, start_line: int, start_col: int, nl: bool) -> Token:
        self._advance()  # opening quote
        chars: list[str] = []
        escapes = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
        while not self._at_end():
            ch = self._advance()
            if ch == '"':
                return Token(TokenKind.STRING, "".join(chars), self._span_from(start_line, start_col), nl)
            if ch == "\n":
                break
            if ch == "\\":
                if self._at_end():
                    break
                esc = self._advance()
                if esc not in escapes:
                    raise FlowError(
                        kind="LexError",
                        code="E003",
                        message=f"Unknown string escape '\\{esc}'",
                        span=self._span_from(start_line, start_col),
                        hint="Supported escapes are \\n, \\t, \\r, \\\", and \\\\.",
                    )
                chars.append(escapes[esc])
            else:
                chars.append(ch)
        raise FlowError(
            kind="LexError",
            code="E004",
            message="Unterminated string literal",
            span=self._span_from(start_line, start_col),
            hint="Add a closing '\"' on the same line.",
        )

    def _lex_number(self, start_line: int, start_col: int, nl: bool) -> Token:
        chars: list[str] = []
        while not self._at_end() and self._peek().isdigit():
            chars.append(self._advance())
        is_float = False
        if self._peek() == "." and self._peek(1).isdigit():
            is_float = True
            chars.append(self._advance())
            while not self._at_end() and self._peek().isdigit():
                chars.append(self._advance())
        kind = TokenKind.FLOAT if is_float else TokenKind.INT
        return Token(kind, "".join(chars), self._span_from(start_line, start_col), nl)

    def _lex_ident(self, start_line: int, start_col: int, nl: bool) -> Token:
        chars: list[str] = []
        while not self._at_end() and (self._peek().isalnum() or self._peek() == "_"):
            chars.append(self._advance())
        text = "".join(chars)
        kind = KEYWORDS.get(text, TokenKind.IDENT)
        return Token(kind, text, self._span_from(start_line, start_col), nl)

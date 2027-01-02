//! Lexer for Flow v0.5 with exact spans and preceding-newline flags.

use crate::error::{FlowError, SourceSpan};
use crate::token::{lookup_keyword, Token, TokenKind};

pub struct Lexer {
    chars: Vec<char>,
    filename: String,
    pos: usize,
    line: usize,
    col: usize,
    saw_newline: bool,
}

impl Lexer {
    pub fn new(source: &str, filename: impl Into<String>) -> Self {
        let cleaned = source.strip_prefix('\u{feff}').unwrap_or(source);
        Self {
            chars: cleaned.chars().collect(),
            filename: filename.into(),
            pos: 0,
            line: 1,
            col: 1,
            saw_newline: false,
        }
    }

    pub fn tokenize(mut self) -> Result<Vec<Token>, FlowError> {
        let mut tokens = Vec::new();
        while !self.at_end() {
            self.skip_whitespace_and_comments()?;
            if self.at_end() {
                break;
            }
            let tok = self.next_token()?;
            tokens.push(tok);
            self.saw_newline = false;
        }
        let eof_span = SourceSpan::new(&self.filename, self.line, self.col, self.line, self.col);
        tokens.push(Token {
            kind: TokenKind::Eof,
            lexeme: String::new(),
            span: eof_span,
            has_newline_before: self.saw_newline,
        });
        Ok(tokens)
    }

    fn at_end(&self) -> bool {
        self.pos >= self.chars.len()
    }

    fn peek(&self, offset: usize) -> char {
        self.chars.get(self.pos + offset).copied().unwrap_or('\0')
    }

    fn advance(&mut self) -> char {
        let ch = self.chars[self.pos];
        self.pos += 1;
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
            self.saw_newline = true;
        } else {
            self.col += 1;
        }
        ch
    }

    fn span_from(&self, start_line: usize, start_col: usize) -> SourceSpan {
        SourceSpan::new(&self.filename, start_line, start_col, self.line, self.col)
    }

    fn skip_whitespace_and_comments(&mut self) -> Result<(), FlowError> {
        while !self.at_end() {
            let ch = self.peek(0);
            if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                self.advance();
            } else if ch == '/' && self.peek(1) == '/' {
                while !self.at_end() && self.peek(0) != '\n' {
                    self.advance();
                }
            } else if ch == '/' && self.peek(1) == '*' {
                let (sl, sc) = (self.line, self.col);
                self.advance();
                self.advance();
                while !self.at_end() && !(self.peek(0) == '*' && self.peek(1) == '/') {
                    self.advance();
                }
                if self.at_end() {
                    return Err(FlowError::new(
                        "LexError",
                        "E001",
                        "Unterminated block comment",
                        Some(self.span_from(sl, sc)),
                    )
                    .with_hint("Close the block comment with '*/'."));
                }
                self.advance();
                self.advance();
            } else {
                break;
            }
        }
        Ok(())
    }

    fn next_token(&mut self) -> Result<Token, FlowError> {
        let (sl, sc) = (self.line, self.col);
        let nl = self.saw_newline;
        let ch = self.peek(0);

        if ch == '"' {
            return self.lex_string(sl, sc, nl);
        }
        if ch.is_ascii_digit() {
            return Ok(self.lex_number(sl, sc, nl));
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            return Ok(self.lex_ident(sl, sc, nl));
        }

        let single = match ch {
            '(' => Some(TokenKind::LParen),
            ')' => Some(TokenKind::RParen),
            '{' => Some(TokenKind::LBrace),
            '}' => Some(TokenKind::RBrace),
            '[' => Some(TokenKind::LBracket),
            ']' => Some(TokenKind::RBracket),
            ',' => Some(TokenKind::Comma),
            ':' => Some(TokenKind::Colon),
            '?' => Some(TokenKind::Question),
            '+' => Some(TokenKind::Plus),
            '*' => Some(TokenKind::Star),
            '%' => Some(TokenKind::Percent),
            _ => None,
        };
        if let Some(kind) = single {
            self.advance();
            return Ok(Token {
                kind,
                lexeme: ch.to_string(),
                span: self.span_from(sl, sc),
                has_newline_before: nl,
            });
        }

        let ch2 = self.peek(1);
        let two = match (ch, ch2) {
            ('-', '>') => Some((TokenKind::Arrow, "->")),
            ('=', '>') => Some((TokenKind::FatArrow, "=>")),
            ('|', '>') => Some((TokenKind::PipeOp, "|>")),
            ('|', '|') => Some((TokenKind::Or, "||")),
            ('&', '&') => Some((TokenKind::And, "&&")),
            ('=', '=') => Some((TokenKind::Eq, "==")),
            ('!', '=') => Some((TokenKind::Neq, "!=")),
            ('<', '=') => Some((TokenKind::Lte, "<=")),
            ('>', '=') => Some((TokenKind::Gte, ">=")),
            ('.', '.') => Some((TokenKind::DotDot, "..")),
            _ => None,
        };
        if let Some((kind, lex)) = two {
            self.advance();
            self.advance();
            return Ok(Token {
                kind,
                lexeme: lex.to_string(),
                span: self.span_from(sl, sc),
                has_newline_before: nl,
            });
        }

        let one = match ch {
            '=' => Some(TokenKind::Assign),
            '|' => Some(TokenKind::Pipe),
            '<' => Some(TokenKind::Lt),
            '>' => Some(TokenKind::Gt),
            '-' => Some(TokenKind::Minus),
            '/' => Some(TokenKind::Slash),
            '!' => Some(TokenKind::Bang),
            '.' => Some(TokenKind::Dot),
            _ => None,
        };
        if let Some(kind) = one {
            self.advance();
            return Ok(Token {
                kind,
                lexeme: ch.to_string(),
                span: self.span_from(sl, sc),
                has_newline_before: nl,
            });
        }

        self.advance();
        Err(FlowError::new(
            "LexError",
            "E002",
            format!("Unexpected character {:?}", ch),
            Some(self.span_from(sl, sc)),
        )
        .with_hint("Remove or replace the invalid character."))
    }

    fn lex_string(&mut self, sl: usize, sc: usize, nl: bool) -> Result<Token, FlowError> {
        self.advance(); // opening quote
        let mut out = String::new();
        while !self.at_end() {
            let ch = self.advance();
            if ch == '"' {
                return Ok(Token {
                    kind: TokenKind::Str,
                    lexeme: out,
                    span: self.span_from(sl, sc),
                    has_newline_before: nl,
                });
            }
            if ch == '\n' {
                break;
            }
            if ch == '\\' {
                if self.at_end() {
                    break;
                }
                let esc = self.advance();
                match esc {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    _ => {
                        return Err(FlowError::new(
                            "LexError",
                            "E003",
                            format!("Unknown string escape '\\{}'", esc),
                            Some(self.span_from(sl, sc)),
                        )
                        .with_hint("Supported escapes are \\n, \\t, \\r, \\\", and \\\\."));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        Err(FlowError::new(
            "LexError",
            "E004",
            "Unterminated string literal",
            Some(self.span_from(sl, sc)),
        )
        .with_hint("Add a closing '\"' on the same line."))
    }

    fn lex_number(&mut self, sl: usize, sc: usize, nl: bool) -> Token {
        let mut text = String::new();
        while !self.at_end() && self.peek(0).is_ascii_digit() {
            text.push(self.advance());
        }
        let mut is_float = false;
        if self.peek(0) == '.' && self.peek(1).is_ascii_digit() {
            is_float = true;
            text.push(self.advance());
            while !self.at_end() && self.peek(0).is_ascii_digit() {
                text.push(self.advance());
            }
        }
        if matches!(self.peek(0), 'e' | 'E') {
            let has_sign = matches!(self.peek(1), '+' | '-');
            let digit_pos = if has_sign { 2 } else { 1 };
            if self.peek(digit_pos).is_ascii_digit() {
                is_float = true;
                text.push(self.advance()); // 'e' / 'E'
                if has_sign {
                    text.push(self.advance()); // '+' / '-'
                }
                while !self.at_end() && self.peek(0).is_ascii_digit() {
                    text.push(self.advance());
                }
            }
        }
        Token {
            kind: if is_float { TokenKind::Float } else { TokenKind::Int },
            lexeme: text,
            span: self.span_from(sl, sc),
            has_newline_before: nl,
        }
    }

    fn lex_ident(&mut self, sl: usize, sc: usize, nl: bool) -> Token {
        let mut text = String::new();
        while !self.at_end() && (self.peek(0).is_ascii_alphanumeric() || self.peek(0) == '_') {
            text.push(self.advance());
        }
        let kind = lookup_keyword(&text).unwrap_or(TokenKind::Ident);
        Token {
            kind,
            lexeme: text,
            span: self.span_from(sl, sc),
            has_newline_before: nl,
        }
    }
}

//! Token definitions for Flow v0.5.

use crate::error::SourceSpan;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    // Literals & identifiers
    Int,
    Float,
    Str,
    Ident,

    // Keywords
    Fn,
    Let,
    Type,
    Enum,
    Extern,
    Match,
    Test,
    Import,
    Require,
    Ensure,
    If,
    Else,
    True,
    False,
    Mut,
    For,
    In,
    Loop,
    Break,
    Continue,

    // Delimiters
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Dot,
    DotDot,
    Question,

    // Operators
    Assign,
    Arrow,
    FatArrow,
    PipeOp,
    Pipe,
    Or,
    And,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,

    Eof,
}

pub fn lookup_keyword(word: &str) -> Option<TokenKind> {
    match word {
        "fn" => Some(TokenKind::Fn),
        "let" => Some(TokenKind::Let),
        "type" => Some(TokenKind::Type),
        "enum" => Some(TokenKind::Enum),
        "extern" => Some(TokenKind::Extern),
        "match" => Some(TokenKind::Match),
        "test" => Some(TokenKind::Test),
        "import" => Some(TokenKind::Import),
        "require" => Some(TokenKind::Require),
        "ensure" => Some(TokenKind::Ensure),
        "if" => Some(TokenKind::If),
        "else" => Some(TokenKind::Else),
        "true" => Some(TokenKind::True),
        "false" => Some(TokenKind::False),
        "mut" => Some(TokenKind::Mut),
        "for" => Some(TokenKind::For),
        "in" => Some(TokenKind::In),
        "loop" => Some(TokenKind::Loop),
        "break" => Some(TokenKind::Break),
        "continue" => Some(TokenKind::Continue),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub lexeme: String,
    pub span: SourceSpan,
    pub has_newline_before: bool,
}

//! AST node definitions for Flow v0.5.

use crate::error::SourceSpan;

#[derive(Debug, Clone)]
pub enum TypeNode {
    Named {
        name: String,
        args: Vec<TypeNode>,
        span: SourceSpan,
    },
    Fn {
        params: Vec<TypeNode>,
        ret: Box<TypeNode>,
        span: SourceSpan,
    },
}

impl TypeNode {
    pub fn span(&self) -> &SourceSpan {
        match self {
            TypeNode::Named { span, .. } | TypeNode::Fn { span, .. } => span,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub type_ann: TypeNode,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct Contract {
    pub kind: String, // "require" | "ensure"
    pub expr: Expr,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct ImportDecl {
    pub path: String,
    pub alias: Option<String>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct FieldDef {
    pub name: String,
    pub type_ann: TypeNode,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct TypeDecl {
    pub name: String,
    pub type_params: Vec<String>,
    pub fields: Vec<FieldDef>,
    pub invariants: Vec<Contract>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct VariantDef {
    pub name: String,
    pub payload_type: Option<TypeNode>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct EnumDecl {
    pub name: String,
    pub type_params: Vec<String>,
    pub variants: Vec<VariantDef>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct ExternFnDecl {
    pub name: String,
    pub binding: Option<String>,
    pub params: Vec<Param>,
    pub ret_type: TypeNode,
    pub contracts: Vec<Contract>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct FnDecl {
    pub name: String,
    pub is_pure: bool,
    pub is_memo: bool,
    pub type_params: Vec<String>,
    pub params: Vec<Param>,
    pub ret_type: Option<TypeNode>,
    pub contracts: Vec<Contract>,
    pub body: Block,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct TestDecl {
    pub name: String,
    pub body: Block,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct LetDecl {
    pub name: String,
    pub is_mut: bool,
    pub type_ann: Option<TypeNode>,
    pub value: Expr,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub enum BlockItem {
    Let(LetDecl),
    Assign { name: String, value: Expr, span: SourceSpan },
    Expr(Expr),
}

#[derive(Debug, Clone)]
pub struct Block {
    pub items: Vec<BlockItem>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct LambdaParam {
    pub name: String,
    pub type_ann: Option<TypeNode>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct RecordFieldInit {
    pub name: String,
    pub value: Expr,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub enum LiteralValue {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
}

#[derive(Debug, Clone)]
pub enum Pattern {
    Wildcard { span: SourceSpan },
    Ident { name: String, span: SourceSpan },
    Literal { value: LiteralValue, span: SourceSpan },
    Variant { name: String, inner: Option<Box<Pattern>>, span: SourceSpan },
}

impl Pattern {
    pub fn span(&self) -> &SourceSpan {
        match self {
            Pattern::Wildcard { span }
            | Pattern::Ident { span, .. }
            | Pattern::Literal { span, .. }
            | Pattern::Variant { span, .. } => span,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pattern: Pattern,
    pub body: ArmBody,
    pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub enum ArmBody {
    Block(Block),
    Expr(Expr),
}

impl ArmBody {
    pub fn span(&self) -> &SourceSpan {
        match self {
            ArmBody::Block(b) => &b.span,
            ArmBody::Expr(e) => e.span(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ElseBranch {
    Block(Block),
    If(Box<Expr>),
}

#[allow(dead_code)]
impl ElseBranch {
    pub fn span(&self) -> &SourceSpan {
        match self {
            ElseBranch::Block(b) => &b.span,
            ElseBranch::If(e) => e.span(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Expr {
    Int { value: i64, span: SourceSpan },
    Float { value: f64, span: SourceSpan },
    Str { value: String, span: SourceSpan },
    Bool { value: bool, span: SourceSpan },
    Unit { span: SourceSpan },
    Ident { name: String, span: SourceSpan },
    List { elements: Vec<Expr>, span: SourceSpan },
    RecordLit { type_name: String, base: Option<Box<Expr>>, fields: Vec<RecordFieldInit>, span: SourceSpan },
    Unary { op: String, operand: Box<Expr>, span: SourceSpan },
    Binary { op: String, left: Box<Expr>, right: Box<Expr>, span: SourceSpan },
    Pipe { left: Box<Expr>, target: Box<Expr>, span: SourceSpan },
    Call { callee: Box<Expr>, args: Vec<Expr>, span: SourceSpan },
    Index { target: Box<Expr>, index: Box<Expr>, span: SourceSpan },
    Field { target: Box<Expr>, field: String, span: SourceSpan },
    Try { expr: Box<Expr>, span: SourceSpan },
    If { cond: Box<Expr>, then_block: Block, else_branch: Option<ElseBranch>, span: SourceSpan },
    For { var: String, iter: Box<Expr>, body: Block, span: SourceSpan },
    Loop { max_iters: Box<Expr>, body: Block, else_branch: Option<Block>, span: SourceSpan },
    Sandbox { options: Vec<(String, Expr)>, body: Block, span: SourceSpan },
    DryRun { body: Block, span: SourceSpan },
    Break { value: Option<Box<Expr>>, span: SourceSpan },
    Continue { span: SourceSpan },
    Match { subject: Box<Expr>, arms: Vec<MatchArm>, span: SourceSpan },
    Lambda { params: Vec<LambdaParam>, ret_type: Option<TypeNode>, body: Box<ArmBody>, span: SourceSpan },
    Block(Block),
}

impl Expr {
    pub fn span(&self) -> &SourceSpan {
        match self {
            Expr::Int { span, .. }
            | Expr::Float { span, .. }
            | Expr::Str { span, .. }
            | Expr::Bool { span, .. }
            | Expr::Unit { span }
            | Expr::Ident { span, .. }
            | Expr::List { span, .. }
            | Expr::RecordLit { span, .. }
            | Expr::Unary { span, .. }
            | Expr::Binary { span, .. }
            | Expr::Pipe { span, .. }
            | Expr::Call { span, .. }
            | Expr::Index { span, .. }
            | Expr::Field { span, .. }
            | Expr::Try { span, .. }
            | Expr::If { span, .. }
            | Expr::For { span, .. }
            | Expr::Loop { span, .. }
            | Expr::Sandbox { span, .. }
            | Expr::DryRun { span, .. }
            | Expr::Break { span, .. }
            | Expr::Continue { span }
            | Expr::Match { span, .. }
            | Expr::Lambda { span, .. } => span,
            Expr::Block(b) => &b.span,
        }
    }
}

#[derive(Debug, Clone)]
pub enum TopItem {
    Import(ImportDecl),
    Type(TypeDecl),
    Enum(EnumDecl),
    ExternFn(ExternFnDecl),
    Fn(FnDecl),
    Test(TestDecl),
    Let(LetDecl),
    Expr(Expr),
}

impl TopItem {
    pub fn span(&self) -> &SourceSpan {
        match self {
            TopItem::Import(d) => &d.span,
            TopItem::Type(d) => &d.span,
            TopItem::Enum(d) => &d.span,
            TopItem::ExternFn(d) => &d.span,
            TopItem::Fn(d) => &d.span,
            TopItem::Test(d) => &d.span,
            TopItem::Let(d) => &d.span,
            TopItem::Expr(e) => e.span(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Program {
    pub items: Vec<TopItem>,
    pub span: SourceSpan,
}

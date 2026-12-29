# Flow v0.1 Specification

Flow is a statically-typed, expression-oriented, semicolon-free language designed for maximum clarity and verification by both humans and AI.

## Core Design Principles

1. **Zero Boilerplate, Zero Semicolons:** Statements in a block are separated by newlines. The final expression in any `{ ... }` block is its return value.
2. **One Canonical Form:** Strict types (no implicit numeric coercion), non-associative equality/comparisons, and mandatory `{ ... }` braces on `if` / `else`.
3. **Composable Pipelines (`|>`):** `a |> f(b)` desugars strictly to `f(a, b)` (injecting the left-hand value as the **first** argument). Multi-line pipelines (`|>` at the start of a new line) are natively supported.
4. **Built-in Contracts (`require` / `ensure`):** Preconditions and postconditions sit directly in the function header, type-checked to `Bool`, verified statically when arguments are constant, and enforced at runtime with exact source spans. Inside `ensure`, `result` is bound to the function's return value.
5. **Immutable Records (`type`) & Explicit Errors (`Result<T, E>` + `?`):** Structured data types with dot field access (`user.name`), `Ok(v)` / `Err(e)` constructors, `?` early-return propagation, and exhaustive `match` expressions.
6. **Unambiguous Lambdas (`|...| => ...`):** Pipe-delimited parameter lists make lambda parsing strictly LL(1) with zero backtracking.
7. **Structured Diagnostics:** Every compile-time and runtime error carries `{kind, code, message, span, hint}` and can be emitted for humans or as JSON (`--json`).

---

## Formal EBNF Grammar

```ebnf
Program         ::= { TopItem } EOF ;
TopItem         ::= ImportDecl | TypeDecl | EnumDecl | ExternFnDecl | FnDecl | LetDecl | Expr ;

ImportDecl      ::= "import" StringLit ;
TypeDecl        ::= "type" Ident "{" { FieldDef } "}" ;
FieldDef        ::= Ident ":" Type [ "," ] ;

EnumDecl        ::= "enum" Ident [ "<" Ident { "," Ident } ">" ] "{" { VariantDef } "}" ;
VariantDef      ::= Ident [ "(" Type ")" ] [ "," ] ;

ExternFnDecl    ::= "extern" [ StringLit ] "fn" Ident "(" [ ParamList ] ")" "->" Type { Contract } ;

FnDecl          ::= "fn" Ident "(" [ ParamList ] ")" [ "->" Type ]
                    { Contract } Block ;
ParamList       ::= Param { "," Param } [ "," ] ;
Param           ::= Ident ":" Type ;

Contract        ::= "require" Expr
                  | "ensure"  Expr ;

LetDecl         ::= "let" Ident [ ":" Type ] "=" Expr ;

(* ==================== Types ==================== *)
Type            ::= FnType | BaseType ;
FnType          ::= "(" [ TypeList ] ")" "->" Type ;
TypeList        ::= Type { "," Type } [ "," ] ;
BaseType        ::= "Int"
                  | "Float"
                  | "String"
                  | "Bool"
                  | "Unit"
                  | "List" "<" Type ">"
                  | "Result" "<" Type "," Type ">"
                  | Ident [ "<" Type { "," Type } ">" ] ;

(* ==================== Blocks & Statements ==================== *)
Block           ::= "{" { BlockItem } "}" ;
BlockItem       ::= LetDecl | Expr ;
(* Note: When consecutive items appear in a Block, they must be separated
   by at least one newline. The final Expr (if any) yields the Block's value;
   if the Block ends with a LetDecl or is empty, its value is Unit. *)

(* ==================== Expressions (Lowest -> Highest) ==================== *)
Expr            ::= LambdaExpr | PipeExpr ;

LambdaExpr      ::= "|" [ LambdaParamList ] "|" [ "->" Type ] "=>" ( Block | Expr ) ;
LambdaParamList ::= LambdaParam { "," LambdaParam } [ "," ] ;
LambdaParam     ::= Ident [ ":" Type ] ;

(* 1. Pipe: left-associative, may continue across a newline *)
PipeExpr        ::= OrExpr { "|>" PostfixExpr } ;

(* 2. Logical OR: left-associative *)
OrExpr          ::= AndExpr { "||" AndExpr } ;

(* 3. Logical AND: left-associative *)
AndExpr         ::= EqExpr { "&&" EqExpr } ;

(* 4. Equality: non-associative *)
EqExpr          ::= CmpExpr [ ( "==" | "!=" ) CmpExpr ] ;

(* 5. Comparison: non-associative *)
CmpExpr         ::= AddExpr [ ( "<" | "<=" | ">" | ">=" ) AddExpr ] ;

(* 6. Additive: left-associative *)
AddExpr         ::= MulExpr { ( "+" | "-" ) MulExpr } ;

(* 7. Multiplicative: left-associative *)
MulExpr         ::= UnaryExpr { ( "*" | "/" | "%" ) UnaryExpr } ;

(* 8. Unary: right-associative prefix *)
UnaryExpr       ::= ( "!" | "-" ) UnaryExpr
                  | PostfixExpr ;

(* 9. Postfix (Calls, Indexing, Field Access, Try): left-associative, same line unless inside ()/[] *)
PostfixExpr     ::= PrimaryExpr { CallSuffix | IndexSuffix | FieldSuffix | "?" } ;
CallSuffix      ::= "(" [ ArgList ] ")" ;
IndexSuffix     ::= "[" Expr "]" ;
FieldSuffix     ::= "." Ident ;
ArgList         ::= Expr { "," Expr } [ "," ] ;

(* 10. Primary *)
PrimaryExpr     ::= Literal
                  | "()"
                  | RecordLit
                  | Ident
                  | IfExpr
                  | MatchExpr
                  | Block
                  | ListLiteral
                  | "(" Expr ")" ;

RecordLit       ::= Ident "{" [ FieldInit { "," FieldInit } [ "," ] ] "}" ;
FieldInit       ::= Ident ":" Expr ;

MatchExpr       ::= "match" Expr "{" { MatchArm } "}" ;
MatchArm        ::= Pattern "=>" ( Block | Expr ) ;
Pattern         ::= "_"
                  | Ident "(" Pattern ")"
                  | Literal
                  | Ident ;

IfExpr          ::= "if" Expr Block [ "else" ( Block | IfExpr ) ] ;
ListLiteral     ::= "[" [ ArgList ] "]" ;

Literal         ::= IntLit | FloatLit | StringLit | BoolLit ;
BoolLit         ::= "true" | "false" ;
```

### Notes on Grammar Refinements
- `IfExpr` without an `else` branch evaluates to `Unit` (so `if cond { print("ok") }` works ergonomically for side effects, while `if cond { a } else { b }` requires both branches to have matching types).
- `PipeExpr` targets a `CallOrIdent`: `x |> foo` desugars to `foo(x)`, and `x |> foo(y)` desugars to `foo(x, y)`. Wait: what if someone pipes into a lambda or expression like `x |> (|v| => v + 1)`? Supporting `PrimaryExpr` or `CallExpr` on the right of `|>`? Let's make `PipeExpr` accept `CallExpr` or `PrimaryExpr`? Wait: if RHS is `filter(|x| => x > 0)`, that's a `Call` (`Ident "(" ArgList ")"`). If RHS is `print` (bare identifier) or `print()`, both work! Allowing `PostfixExpr` (e.g. `f(a)`, `f`, `(|x| => x + 1)`) on the RHS of `|>` is super clean: if RHS is a `CallNode`, prepend LHS to its args; otherwise call `RHS(LHS)`! Let's check: does `x |> f(a) |> g` parse cleanly? Yes, because `PostfixExpr` has higher precedence than `|>`, so `f(a)` is parsed as a `CallNode` and `g` as an `IdentNode`!
- Let's also allow `fn` without `-> Type` to default to `-> Unit` for side-effecting helper/main functions.

# The Story of Flow

*From a minimal Python prototype to a zero-dependency, contract-verified, sandboxed Rust scripting language.*

---

## Chapter 1: Starting from First Principles

Flow began with a single question:

> *"If we were to seriously write a programming language, what would it be?"*

The goal was clear: **make scripting and orchestration simpler to read, safer to run, and easier to verify before execution.**

---

## Chapter 2: Designing an Unambiguous Grammar

Flow's grammar balanced two competing goals:

- **Ergonomics:** Zero semicolons, expression-oriented blocks, header-level `require`/`ensure` contracts, and `|>` pipelines.
- **Formality:** Strict LL(1) unambiguity, mandatory `{ ... }` braces on `if`/`else`, non-associative comparisons (`a < b < c` rejected), and Rust-style `|x| => ...` lambdas to eliminate lookahead conflicts.

The resulting rules:
- **Semicolons:** None (newline-separated statements inside blocks, with `|>` explicitly allowed across newlines).
- **Lambdas:** `|x| => x + 1` (zero backtracking).
- **Contracts:** `require` / `ensure` directly in the function header.

---

## Chapter 3: Prototyping & Auditing (Python v0.1–v0.5)

Python made rapid iteration effortless:

1. **v0.1:** Lexer, Pratt + recursive-descent parser, bidirectional type checker, contract-enforcing evaluator, structured JSON diagnostics (`--json`), and initial tests.
2. **v0.2:** Immutable records (`type`), field access (`.`), `Result<T, E>` with `Ok`/`Err`/`?`, exhaustive `match`, and compile-time static contract checks (`C001`/`C002`).
3. **Adversarial Audit:** Testing edge cases caught 5 real compiler bugs — lambda inference in `5 |> (|x| => ...)`, missing `()` unit literal, forward/recursive record types (`List<Node>` vs direct cycles `T017`), closure lexical shadowing mutation, and `?` inside contracts (`T013`).
4. **Bytecode VM:** Replaced tree-walking with a stack VM, parallel `IntEnum` arrays, `stack_base` unwinding on `TRY_UNWRAP`, and a `reentry_depth` guard (`R005`).
5. **Modules, ADTs & Sandboxing (v0.3–v0.5):**
   - Multi-file `import "path.fl"` and diamond deduplication (`loader.py`).
   - User-defined generic ADTs (`enum Option<T>`, recursive `enum JsonValue`) unified with `Result<T, E>` behind 3 uniform opcodes: `MAKE_VARIANT`, `CHECK_TAG`, `UNWRAP_PAYLOAD`.
   - Deny-by-default capability sandboxing (`fs.read`, `fs.write`, `net.http`, `env.read`, `ffi.call`) with canonical path checks where denials return `Err("Permission denied: ...")` instead of crashing.
   - Namespaced stdlib (`std/*`), typed `extern fn` host interop, and `flow inspect --json`.

The Python prototype reached **55/55 passing tests** and was **frozen as the v0.5 differential oracle**.

---

## Chapter 4: Porting to Rust (`flow-rs/`, v0.5 → v1.0)

To ship a single native binary with zero external Cargo dependencies in the core:

- **Bytecode VM & Fuel Limit:** Compact `Copy` `OpCode` with side tables, flat `Vec<Value>` operand/locals stack, dense compile-time record field indices, `remaining_steps: u64` fuel counter (`--max-steps=<N>` → `R007`), and UTF-8 BOM tolerance.
- **Developer Toolchain:** `flow init` + `flow.toml`, `flow fmt [--write]`, inline `test "name" { ... }` blocks (`flow test`), `flow repl`, `flow verify --json`, `flow fix --write`, and `flow add` + SHA-256 `flow.lock` (zero `postinstall` scripts).
- **Static Contract Prover:** `IntRange { min, max, not_zero }` intervals plus a relational ordering graph (`RelEnv` with transitive closure) and branch-sensitive postcondition proving — proving `clamp(v, lo, hi)` statically with zero Z3.
- **Zero-Dep Stdlib & Optional Features:** 17 zero-dep modules (incl. `base64`, `bytes`, `path`, `url`, `template`, `log`, OS-entropy `uuid`, Hinnant ISO-8601 `time` w/ mock clock, immutable `map`, `list`), plus opt-in Cargo features (`regex`, `http`, `sqlite`, `wasm` w/ string ABI, `ai`, `full`).
- **IDE & Python Integration:** Zero-dep stdio JSON-RPC `flow lsp` (hover proofs, definition, outline, completion, signature help, token rename, semantic tokens, Quick Fix, format), VS Code client (`flow-rs/editors/vscode/`), and PyO3 bindings (`flow-py/`).
- **Ecosystem & Spec:** Frozen [`SPEC_v1.0.md`](SPEC_v1.0.md), Scoop/Homebrew/winget manifests (`packaging/`), static registry prototype (`registry/index.json`), and dual slim/full cross-platform releases.
- **Security & Soundness Hardening (`v1.0.1`):** Disabled SQLite `ATTACH DATABASE` (`SQLITE_LIMIT_ATTACHED = 0`), enforced per-hop `net.http` checks on HTTP/AI redirects (max 5), capped `range()` at `1,000,000` (`R002`) with fuel accounting (`R007`), invalidated `RelEnv` facts on `let` shadowing and guarded `IntRange` against `i64` overflow, and added parser nesting cap `MAX_NESTING_DEPTH = 32` (`P008`).

---

## Key Numbers (`v1.0.1`)

| Metric | Value |
| :--- | :--- |
| External Cargo crates in default build | **0** (`std` + OS entropy APIs only) |
| Active Rust engine (`flow-rs/src/`) | **23 files, 11,218 lines** |
| Slim binary size (Windows) | **1.93 MB** (`0.73 MB` zipped) |
| Full binary archive size (Windows, `v1.0.0`) | **4.29 MB** zipped (`~9.5 MB` binary) |
| Native Rust tests (`flow-rs/tests/`) | **20 default / 25 `--features full`** |
| Python v0.5 oracle test suite | **55/55 passing** |
| Differential oracle parity (`diff_oracle.py`) | **11/11 matched** |
| `fib(22)` vs Python v0.5 oracle VM | **~11.5x faster** (incl. Windows process spawn) |

---

## Where Flow Can Go Next
- In-browser WebAssembly playground (`wasm32` build of `flow-rs` on GitHub Pages)
- Publishing `flow-lang` to PyPI and the VS Code extension to the Marketplace
- Cross-file workspace indexing in `flow lsp`
- Interprocedural `ensure` propagation across function calls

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

- **Bytecode VM & Fuel Limit:** Compact `Copy` `OpCode` with side tables, flat `Vec<Value>` operand/locals stack, boxed `Record`/`Extern` keeping `Value <= 48 B`, dense compile-time record field indices, `call_value_1`/`call_value_2` higher-order fast paths, frame-cached dispatch, `remaining_steps: u64` fuel counter (`--max-steps=<N>` → `R007`), memory budget (`--max-mem-mb=<N>` → `R008`), wall-clock deadline (`--timeout-ms=<N>` → `R009`), `max_reentry_depth = 24` (`R005`), and UTF-8 BOM tolerance.
- **Developer Toolchain:** `flow init --template=cli|pipeline|worker|api --agent`, `flow.toml` (`cmd_timeout_ms`, `[extern.<name>]`), `flow fmt [--write|--check]`, directory-aware `flow test [--filter|--changed]` with SHA-256 import-graph caching, `flow gate`, `flow watch`, `flow guide [--ai|--compact|--json]`, `flow explain <CODE>`, `flow doc [module|builtin]`, `flow doctor`, `flow completions`, `flow repl`, `flow verify --json`, `flow build` (Proof-Carrying Bytecode `.flb`), `flow bind --pyi|--dts|--json-schema`, `flow run --fn=<name> --arg=<json>`, `--record`/`--replay` deterministic traces (`R010`), `flow fix --write`, standardized exit codes (`0`–`5`), and `flow add` + SHA-256 `flow.lock` (zero `postinstall` scripts).
- **Static Contract Prover:** `IntRange { min, max, not_zero }` intervals plus a relational ordering graph (`RelEnv` with transitive closure), branch-sensitive postcondition proving (proving `clamp(v, lo, hi)` statically with zero Z3), **bytecode elision of proven `ensure` clauses**, and **interprocedural `ensure` return-range summaries**.
- **Zero-Dep Stdlib & Optional Features:** 20 zero-dep modules (150 total builtins across 25 modules — incl. `base64`, `bytes`, `path`, `url` w/ `route_match`/`parse_cookies`/`form_encode`, `template`, auto-redacting `log`, OS-entropy `uuid`, Hinnant ISO-8601 `time` w/ mock clock, immutable `map`, `list`, RFC 4180 `csv`, `toml`, `yaml`, `test`, `sha512`, `hmac_sha256`, `verify_hmac_sha256`, `const_time_eq`, pure `resp_json`/`resp_text`/`resp_with_cors`/`resp_sse`), plus opt-in Cargo features (`regex` incl. captures, `http` w/ DNS-pinned `PinnedResolver`/`http_fetch_retry`/`http_batch`, `sqlite` incl. parameterized queries, `wasm` w/ configurable fuel & string ABI, `ai`, `tls` native TLS 1.3 serving, `full`).
- **IDE, Browser & Python Integration:** Zero-dep stdio JSON-RPC `flow lsp` (hover proofs, cross-file go-to-definition, outline, completion, signature help, token rename, semantic tokens, Quick Fix, format), VS Code client (`prism-flow-lang`), zero-dep `wasm32` browser playground (`flow-wasm/` + `playground/`), and PyO3 bindings (`prism-flow-lang` / `import flow_lang`).
- **Ecosystem & Spec:** Frozen [`SPEC_v1.0.md`](SPEC_v1.0.md), Scoop/Homebrew/winget manifests (`packaging/`), static registry prototype (`registry/index.json`), and dual slim/full cross-platform releases.
- **Security & Soundness Hardening:** Disabled SQLite `ATTACH DATABASE` (`SQLITE_LIMIT_ATTACHED = 0`), enforced per-hop `net.http` checks on HTTP/AI redirects (max 5), capped `range()` at `1,000,000` (`R002`) with fuel accounting (`R007`), invalidated `RelEnv` facts on `let` shadowing and guarded `IntRange` against `i64` overflow, added parser nesting cap `MAX_NESTING_DEPTH = 32` (`P008`), enforced `extern "cmd:..."` / `cmd-raw:` / persistent NDJSON `cmd-worker:` isolation (`env_clear()`, threaded stdin, `cmd_timeout_ms`, default `5,000 ms`, `4 MB` stdout cap, strict recursive JSON validation rejecting `NaN`/`Infinity`/closures), transitive effect inference (`effects.rs`), Proof-Carrying Bytecode verification (`.flb`), and capped callback re-entry at `24` (`R005`).

---

## Key Numbers (`v1.5.0`)

| Metric | Value |
| :--- | :--- |
| External Cargo crates in default build | **0** (`std` + OS entropy APIs only) |
| Standard library surface | **25 modules (20 zero-dep), 153 builtins** |
| Error codes (`playground/docs/errors.json`) | **56** (incl. `C003`–`C004`, `R008`–`R011`, `T020`–`T026`) |
| Bytecode format | **`FLB2` + optional Ed25519 `FSIG`** (opcodes `0..=44`, SHA-256 + ABI diagnostics) |
| Browser playground WASM | **~592 KB** (zero external deps, GitHub Pages) |
| Native Rust tests (`flow-rs/tests/`) | **126 default / 131 incl. live `http`+`crypto`+`wasm`** (0 warnings) |
| Python v0.5 oracle test suite | **55/55 passing** |
| Differential oracle parity (`diff_oracle.py`) | **11/11 matched** |
| `fib(22)` vs Python v0.5 oracle VM | **`31.3x` faster** (`29.34 ms` vs `918.13 ms`, incl. spawn) |

---

## Where Flow Can Go Next
- Interactive docs drawer, `Ctrl+K` quick-search, and CI drift gate inside the browser playground
- Publishing `prism-flow-lang` to PyPI and the VS Code Marketplace
- Full workspace-wide symbol indexing & cross-file rename in `flow lsp`
- Optional crate-backed `std/crypto` / `std/jwt` / `std/ws` behind Cargo features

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
- **Developer Toolchain:** `flow init --template=cli|pipeline|worker|api|webhook|edge-proxy --agent`, `flow.toml` (`cmd_timeout_ms`, `[extern.<name>]`, `taint_check`), `flow fmt [--write|--check]`, directory-aware `flow test [--filter|--changed|--fuzz|--virtual-env|--update-snapshots]` with SHA-256 import-graph caching, `flow bench`, `flow map`, `flow deps`, `flow gate [--strict-policy|--strict-fmt]`, `flow watch`, `flow guide [--ai|--compact|--json]`, `flow explain <CODE>`, `flow doc [module|builtin]`, `flow doctor` (with `missing_features` source scanning), `flow completions`, `flow repl` (multi-line + `:help`/`:type`/`:load`/`:reset`/`:clear`), `flow serve`, `flow replay-http` (auto-discovering sibling `<id>.trace.json` & `flow.toml`), `flow trace inspect`, `flow keygen`, `flow verify [--pubkey=]`, `flow build [--sign=]` (Proof-Carrying Bytecode `FLB2` + optional Ed25519 `FSIG`), `flow bind --pyi|--dts|--json-schema`, `flow run --fn=<name> --arg=<json> [--pubkey=]`, `--record`/`--replay` deterministic traces (`R010`), `flow fix --write`, space-separated flags, global `-q`/`-v`, ANSI color (`NO_COLOR`), standardized exit codes (`0`–`5`), and `flow add` + SHA-256 `flow.lock` (zero `postinstall` scripts).
- **Static Contract Prover:** `IntRange { min, max, not_zero }` intervals plus a relational ordering graph (`RelEnv` with transitive closure), branch-sensitive postcondition proving (proving `clamp(v, lo, hi)` statically with zero Z3), **bytecode elision of proven `ensure` clauses**, and **interprocedural `ensure` return-range summaries**.
- **Zero-Dep Stdlib & Optional Features:** 20 zero-dep modules (153 total builtins across 25 modules — incl. `base64`, `bytes`, `path`, `url` w/ `url_query_params_all`/`route_match`/`parse_cookies`/`form_encode`, `template`, auto-redacting `log`, OS-entropy `uuid`, Hinnant ISO-8601 `time` w/ mock clock, immutable `map`, `list`, RFC 4180 `csv`, `toml`, `yaml`, `test` w/ `assert_snapshot`, `sha512`, `hmac_sha256`, `verify_hmac_sha256`, `const_time_eq`, pure `resp_json`/`resp_text`/`resp_with_cors`/`resp_sse`), plus 7 opt-in Cargo features (`regex` incl. captures, `http` w/ DNS-pinned `PinnedResolver`/`http_fetch_retry`/`http_batch`, `sqlite` incl. parameterized queries, `wasm` w/ configurable fuel, `64 MiB` `StoreLimitsBuilder` cap & `i64`/`f64`/`f64_list`/`str`/`bytes` ABIs, `ai`, `tls` native TLS 1.3 serving, `crypto` Ed25519 `FSIG` signing, or `full`).
- **IDE, Browser & Python Integration:** Zero-dep stdio JSON-RPC `flow lsp` (hover proofs, cross-file go-to-definition, outline, completion, signature help, token rename, semantic tokens, Quick Fix, format), VS Code client (`prism-flow-lang`), zero-dep `wasm32` browser playground (`flow-wasm/` + `playground/`), and PyO3 bindings (`prism-flow-lang` / `import flow_lang`).
- **Ecosystem & Spec:** Frozen [`SPEC_v1.0.md`](SPEC_v1.0.md), Scoop/Homebrew/winget manifests (`packaging/`), static registry prototype (`registry/index.json`), and dual slim/full cross-platform releases.
- **Security & Soundness Hardening:** Disabled SQLite `ATTACH DATABASE` (`SQLITE_LIMIT_ATTACHED = 0`), true DNS-pinned SSRF resolution (`PinnedResolver`), per-hop `net.http` checks on HTTP/AI redirects (max 5) with cross-origin credential stripping & `https→http` downgrade refusal, hardened `flow serve` (smuggling defenses, Slowloris & TLS pre-handshake deadlines, bounded chunked decoding, per-IP rate limiting, zero-dep RFC 6455 WebSockets w/ `active_ws` cap, secret redaction in logs/`.req.json`/traces), `T025` auto-tainting on `HttpReq`/`WsMsg`, `FSIG` Ed25519 provenance with no-clobber `0600` keygen, `wasmi::StoreLimitsBuilder` memory/table/instance caps, `range()` capped at `1,000,000` (`R002`) with fuel accounting (`R007`), `RelEnv` invalidation on `let` shadowing & overflow-safe `IntRange`, parser nesting cap `MAX_NESTING_DEPTH = 32` (`P008`), `extern "cmd:..."` / `cmd-raw:` / `cmd-worker:` isolation (`env_clear()`, threaded stdin, `cmd_timeout_ms`, default `5,000 ms`, `4 MB` stdout cap, strict JSON rejecting `NaN`/`Infinity`/closures), transitive effect inference (`effects.rs`), and callback re-entry cap `24` (`R005`).

---

## Key Numbers (`v1.5.0`)

| Metric | Value |
| :--- | :--- |
| External Cargo crates in default build | **0** (`std` + OS entropy APIs only) |
| Standard library surface | **25 modules (20 zero-dep), 153 builtins** |
| Error codes (`playground/docs/errors.json`) | **56** (incl. `C003`–`C004`, `R008`–`R011`, `T020`–`T026`) |
| Bytecode format | **`FLB2` + optional Ed25519 `FSIG`** (opcodes `0..=44`, SHA-256 + ABI diagnostics) |
| Browser playground WASM | **~592 KB** (zero external deps, GitHub Pages) |
| Native Rust tests (`flow-rs/tests/`) | **127 default / 132 incl. live `http`+`crypto`+`wasm`** (0 warnings) |
| Python v0.5 oracle test suite | **55/55 passing** |
| Differential oracle parity (`diff_oracle.py`) | **11/11 matched** |
| `fib(22)` vs Python v0.5 oracle VM | **`31.3x` faster** (`29.34 ms` vs `918.13 ms`, incl. spawn) |

---

## Where Flow Can Go Next
- Full workspace-wide symbol indexing & cross-file rename in `flow lsp`
- Optional `std/jwt` verification helper behind `--features crypto`
- Remote signed package registry (replacing the static `registry/index.json` prototype)
- Additional host SDKs (Node/TS `@prism/flow-wasm` npm package, C-ABI header for Go/Rust)

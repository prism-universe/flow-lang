# Flow Getting Started & Reference Guide

A complete guide to installing, configuring, writing, testing, and sandboxing **Flow (`flow-rs`)**.

---

## 1. Build & Install

### Prerequisites
- Rust toolchain (`rustc` + `cargo`, stable).

### Build the Native Binary
```sh
cargo build --release --manifest-path flow-rs/Cargo.toml
```

### One-Line Prebuilt Install (Recommended)
Download and verify `SHA256SUMS.txt` from [GitHub Releases](https://github.com/prism-universe/flow-lang/releases), or use a one-line installer (verifies SHA-256 automatically):
- **Windows (PowerShell) — Slim (`~2.0 MB`):**
  ```powershell
  irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 | iex
  ```
- **Windows (PowerShell) — Full (`http`, `regex`, `sqlite`, `wasm`, `ai`, `tls`, `crypto`):**
  ```powershell
  $env:FLOW_VARIANT = "full"
  irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 | iex
  ```
- **Linux / macOS — Slim:**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh | sh
  ```
- **Linux / macOS — Full:**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh | sh -s -- --full
  ```

### Install onto `PATH`
- **Windows (PowerShell):**
  ```powershell
  .\flow-rs\scripts\install.ps1
  ```
- **Linux / macOS:**
  ```sh
  ./flow-rs/scripts/install.sh
  ```

Verify:
```powershell
flow --help
```

---

## 2. Your First Flow Project

```powershell
flow init my-app
cd my-app
flow run main.fl
flow test tests/basic.fl
flow fmt main.fl --write
flow inspect --json main.fl
```

`flow init` creates:
- `flow.toml` — declarative sandbox policy and fuel limit
- `main.fl` — starter program
- `tests/basic.fl` — starter built-in test block

### Example `flow.toml`
```toml
[project]
name = "my-app"
version = "0.1.0"

[sandbox]
# Deny-by-default unless listed below:
allow_read = ["./data"]
allow_write = []
allow_net = []
allow_env = []
allow_ffi = []
allow_db = []
allow_wasm = []
max_steps = 500000
cmd_timeout_ms = 5000
# Optional resource envelope & taint firewall mode:
# max_mem_mb = 64
# timeout_ms = 5000
# taint_check = "error"  # "error" | "warn" | "off"

# Optional test-only mocks (used with `flow test --virtual-env`):
# [test.mocks.fs]
# "config.txt" = "mock-value"
# [test.mocks.env]
# API_MODE = "staging"
# [test.mocks.http]
# "https://api.example.com/health" = "{\"ok\":true}"

# Optional per-extern timeout override:
# [extern.analyze]
# timeout_ms = 10000
```

---

## 3. CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| `flow run <file.fl\|.flb> [flags]` | Execute a Flow script or Proof-Carrying Bytecode bundle (deny-by-default sandbox; auto-loads sibling `flow.toml`; `--strict-policy` fails closed on undeclared capabilities; `--fn=<name> --arg=<json>` invokes a typed entry function). |
| `flow serve <file.fl> [flags]` | Run a hardened zero-dep HTTP/1.1 + RFC 6455 WebSocket handler (`--host=`, `--port=`, `--workers=`, `--max-conns=`, `--rate-limit=`, `--ws-fn=`, `--body-timeout-ms=`, `--no-keep-alive`, `--tls-cert=` / `--tls-key=` with `--features tls`, `--record-failures=<dir>`). Validates handlers at startup, prints a compact `READY` banner, serves `/healthz` and Prometheus `/metrics`, enforces TLS pre-handshake deadlines, isolates a fresh VM per request/message, and auto-taints `HttpReq` & `WsMsg`. |
| `flow keygen [--out=<prefix>] [--json]` | Generate an Ed25519 signing keypair (`0600` private key on Unix, no-clobber; `--features crypto`, included in `full`). |
| `flow replay-http <req.json> <file.fl> [--body=<str\|@path>] [--replay=<trace.json>] [--json]` | Replay a captured `.req.json` failure sidecar deterministically offline under `deny_all()` (auto-discovers sibling `<id>.trace.json`, reads sibling `flow.toml` policy, `-v` prints trace notes, verifies `body_sha256`). |
| `flow trace inspect <trace.json> [--json]` | Inspect recorded replay traces with automatic secret redaction. |
| `flow build <file.fl> [--out=<file.flb>] [--sign=<key_file>]` | Compile and bundle verified bytecode (`FLB2`) with embedded Trust Receipt JSON, SHA-256 digest, and optional Ed25519 `FSIG` trailer. |
| `flow check <file.fl> [--json]` | Type-check, verify static contracts, and emit capability manifest. |
| `flow verify <file.fl\|.flb> [--pubkey=<file_or_hex>] [--json] [--strict-policy]` | Print tamper-evident Trust Receipt (`source_sha256`, `missing_features` hints, `proven`/`runtime` contracts with `-v` per-contract list, `function_effects`, fuel bound, VM-escape check, capability diff vs `flow.toml`, `SIGNED`/`UNSIGNED`/`PRESENT (unverified)` badges & auto-verified `FSIG` trailer). |
| `flow bind <file.fl> --pyi\|--dts\|--json-schema` | Generate Python `.pyi`, TypeScript `.d.ts`, or JSON Schema bindings for exported functions and records. |
| `flow fix <file.fl> [--write] [--json]` | Iteratively apply machine-applicable `FlowError.replacement` patches (BOM-safe) and re-check. |
| `flow inspect --json <file.fl>` | Emit full schema: types, enums, functions, externs, tests, `std_modules`, `enabled_features`, `required_capabilities`, `required_ffi`, and `contract_proofs`. |
| `flow test [file.fl\|dir] [--filter=<substr>] [--changed] [--fuzz] [--virtual-env] [--update-snapshots] [--json]` | Discover and run `test` blocks across a file or directory; `--changed` caches SHA-256 + import hashes; `--fuzz` generates contract-guided inputs & shrinks failures; `--virtual-env` uses in-memory `[test.mocks.*]`; `--update-snapshots` updates `__snapshots__/*.snap`. |
| `flow bench <file.fl> [--fn=<name>] [--arg=<json>] [--iters=<N>] [--json]` | Report wall-clock timing (`min/median/mean/max ms`) and exact deterministic VM `fuel_steps`. |
| `flow map [dir\|file.fl] [--json]` | Dump compact repo-wide symbol, contract, effect, and capability map. |
| `flow deps <fn_name> [dir\|file.fl] [--json]` | Trace transitive reverse call-graph impact (affected callers & tests) for a function. |
| `flow gate [file.fl\|dir] [--strict-policy] [--strict-fmt] [--json]` | Run the single CI/agent gate: `fmt --check` (advisory unless `--strict-fmt`) → `check` → `verify` → `test`. |
| `flow fmt <file.fl> [--write\|--check]` | Format source to canonical Flow style (`--check` exits `3` on diff without modifying the file). |
| `flow watch <file.fl\|dir> [--run\|--test\|--verify\|--check]` | Zero-dep 250 ms polling loop re-checking/running/testing/verifying on save. |
| `flow guide [--ai\|--compact\|--json]` | Emit a compiler-generated Flow guide tailored to the exact binary (slim vs `full`) plus real gotchas. |
| `flow explain <CODE> [--json]` | Look up any diagnostic error code offline with cause, fix, and minimal reproducer. |
| `flow doc [module\|builtin] [--json]` | Browse offline stdlib signatures, capabilities, Cargo feature flags, and examples. |
| `flow doctor [dir] [--json]` | Diagnose version, variant, `PATH` shadowing, `flow.toml`, `flow.lock`, `extern` executables, and scan top-level + `src/` `.fl` files for `missing_features`. |
| `flow completions <powershell\|bash\|zsh\|fish>` | Generate shell tab-completion scripts from the CLI command registry. |
| `flow repl` | Interactive REPL printing `=> value : Type` (multi-line `{`/`(`/`[` balance, `:help`, `:type`, `:load`, `:reset`, `:clear`, `:q`). |
| `flow dis <file.fl>` | Disassemble compiled bytecode and nested closures. |
| `flow lsp` | Start stdio JSON-RPC Language Server (diagnostics, hover proofs, cross-file go-to-definition, outline, completion, signature help, token rename, semantic tokens, Quick Fix, format). |
| `flow add <pkg.fl> [--trust]` | Statically inspect, SHA-256 hash, lock in `flow.lock`, and block capability escalation unless `--trust`. |
| `flow init [dir] [--template=cli\|pipeline\|worker\|api\|webhook\|edge-proxy] [--agent]` | Scaffold a new Flow project (`flow.toml`, `main.fl`, `tests/basic.fl`, optional `worker.py` and `AGENTS.md`). |
| `flow update` / `flow --update` | Self-update via the SHA-256-verified installer (`--full`, `--slim`, `--dry-run`). |

### Exit Codes
- `0` — Success
- `1` — Runtime error or test failure
- `2` — CLI usage, invalid flag, or missing file (`I001`)
- `3` — Static error (lex, parse, import, type, static `C001`–`C004`, or `fmt --check` diff)
- `4` — Sandbox policy (`--strict-policy`) or `.flb` integrity / Ed25519 signature refusal
- `5` — Deterministic replay trace mismatch (`R010`)

*Every subcommand supports `--help` / `-h`, `--flag=val` and space-separated `--flag val` (e.g., `--port 8080`, `--out out.flb`), global `-q`/`--quiet` and `-v`/`--verbose`, `--color=auto|always|never` (honors `NO_COLOR`), and `"Did you mean?"` typo suggestions.*

### Sandbox & Execution Flags (`flow run` / `flow test`)
- `--strict-policy` — Fail closed before execution if any required capability is undeclared (`flow run` / `flow verify`)
- `--allow-all` — Grant all capabilities (for trusted local scripts only)
- `--allow-read=<dir>` — Allow reading strictly inside `<dir>` (canonicalized against `../` traversal)
- `--allow-write=<dir>` — Allow writing strictly inside `<dir>`
- `--allow-net=<host>` — Allow HTTP to matching host pattern (e.g., `api.example.com`; wildcard `*` blocks loopback, private, link-local, and metadata IPs unless granted explicitly)
- `--allow-env=<key>` — Allow reading matching environment variable pattern
- `--allow-ffi=<target>` — Allow `extern` target pattern (e.g., `cmd:python*` or `*`; clean `env_clear()` environment, threaded stdin, `cmd_timeout_ms` / `FLOW_CMD_TIMEOUT_MS` default `5,000 ms`, `4 MB` stdout cap)
- `--allow-db=<dir|:memory:>` — Allow SQLite DB access inside `<dir>` or `:memory:` (`ATTACH DATABASE` disabled; use `db_exec_params` / `db_query_params` for parameterized SQL)
- `--allow-wasm=<dir>` — Allow loading/running fuel- & memory-limited WASM modules inside `<dir>` (`FlowVM.wasm_fuel`, default `1,000,000`; `FlowVM.wasm_max_mem_bytes`, default `64 MiB` via `wasmi::StoreLimitsBuilder`)
- `--no-fs` — Explicitly disable filesystem access
- `--max-steps=<N>` — Instruction fuel limit (`R007` when exceeded)
- `--max-mem-mb=<N>` — Cumulative allocation budget (`R008` when exceeded)
- `--timeout-ms=<N>` — Wall-clock deadline (`R009` when exceeded)
- `--record=<trace.json>` / `--replay=<trace.json>` — Record or deterministically replay side-effecting calls (`R010` on mismatch)
- `--fn=<name> --arg=<json>` — Invoke a specific typed function with JSON arguments (`flow run`)
- `--json` — Emit structured JSON diagnostics on errors

---

## 4. Language Reference

### Core Rules
- **No semicolons:** Separate statements with newlines.
- **Expression-oriented:** Blocks `{ ... }`, `if / else`, and `match` evaluate to their final expression.
- **No `null`, no exceptions, no implicit coercions:** `1 + 2.0` is a compile-time `T002` error.
- **Non-associative comparisons:** Write `a < b && b < c` instead of `a < b < c` (`P004`).
- **Immutable bindings:** `let x = ...` is immutable; shadowing creates a fresh slot without mutating existing closures.
- **Unit value:** Written `()` (not `Unit`, which is the type name).

### Types
- Primitives: `Int`, `Float`, `String`, `Bool`, `Unit`
- Collections: `List<T>`, `Map<String, V>` (requires `import "std/map"`)
- Sum types: built-in `Result<T, E>` (`Ok(v)`, `Err(e)`) and user-defined `enum`
- Records: user-defined `type Name { field: Type }`
- Functions: `(T1, T2) -> R`

### Functions & Contracts
```text
fn clamp(x: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  if x < lo { lo } else if x > hi { hi } else { x }
}
```
- `require` runs before the body (and is checked statically on constant/interval-known calls → `C001`).
- `ensure` binds `result` to the return value, runs on **both** normal and early `?` returns, and is checked statically by Flow's interval + relational prover (overflow-safe `i64` bounds, shadowing invalidation, and interprocedural return-range summaries; statically `"proven"` clauses are **elided from bytecode**, while unproven ones stay enforced at runtime as `C002`).
- `?` is **forbidden** inside `require`/`ensure` (`T013`).

### Pipelines (`|>`) & Lambdas (`|x| => ...`)
```text
let total = [10, 20, 30, 40]
  |> filter(|n| => n > 15)
  |> map(|n| => n * 2)
  |> reduce(0, |acc, n| => acc + n)
```
- `a |> f(b)` strictly desugars to `f(a, b)` (left-hand value becomes the **first** argument).
- Multi-line pipelines (`|>` at start of a new line) are natively supported.
- Zero-parameter lambdas use `|| => expr`.
- `?` has higher precedence than `|>`, so wrap a pipeline before propagating: `(" 42 " |> trim() |> to_int())?`.

### Records (`type`) & Generic ADTs (`enum`)
```text
type User {
  name: String
  age: Int
}

enum Option<T> {
  Some(T)
  None
}
```
- Field access: `user.name` (compiled to O(1) dense array index in `flow-rs`).
- Exhaustive `match`: missing variants fail at compile time with exact names (`T014`).
- Nested patterns supported: `Some(Ok(v))`, `Some(Err(_))`, `None`.
- Forward references and recursive `List<Node>` / `List<JsonValue>` work; direct infinite value cycles (`type Loop { s: Loop }`) are rejected (`T017`).

### Modules & Standard Library
Import local files with `import "./helpers.fl"` or aliased as `import "./helpers.fl" as helpers` (diamond imports deduplicated; missing files emit `M001`; cycles emit `M002`).

| Module | Key Functions | Capability |
| :--- | :--- | :--- |
| *(core globals)* | `print`, `str`, `len`, `len_str`, `range`, `push`, `concat`, `map`, `filter`, `reduce`, `assert` | pure |
| `std/math` | `abs_int`, `abs_float`, `min_int`, `max_int`, `sqrt`, `pow`, `floor`, `ceil`, `round`, `sin`, `cos`, `log`, `clamp_int`, `clamp_float` | pure |
| `std/list` | `sort_int`, `sort_str`, `reverse`, `take`, `drop`, `unique_int`, `unique_str`, `any`, `all`, `chunk`, `flatten`, `zip`, `find` | pure |
| `std/map` | `map_new`, `map_set`, `map_get`, `map_has`, `map_remove`, `map_keys`, `map_len`, `map_merge` | pure |
| `std/str` | `split`, `join`, `trim`, `starts_with`, `contains`, `replace`, `to_upper`, `to_lower`, `to_int`, `to_float` | pure |
| `std/base64` | `b64_encode`, `b64_decode`, `hex_encode`, `hex_decode`, `url_encode`, `url_decode` | pure |
| `std/bytes` | `bytes_from_str`, `bytes_to_str`, `bytes_len`, `bytes_slice`, `bytes_concat` (`List<Int>`) | pure |
| `std/path` | `path_join`, `path_ext`, `path_stem`, `path_normalize` | pure |
| `std/url` | `url_parse`, `url_join`, `url_query_params`, `url_query_params_all`, `form_encode`, `parse_cookies`, `route_match` | pure |
| `std/template` | `render_template` (auto HTML-escaping `{{key}}` interpolation) | pure |
| `std/log` | `log_info`, `log_warn`, `log_error` (structured JSON lines with active clock timestamp) | pure |
| `std/uuid` | `uuid_v4`, `uuid_v7` (zero-dep OS entropy: `BCryptGenRandom` / `/dev/urandom`) | pure |
| `std/json` | `json_valid`, `json_get_str`, `json_get_int`, `json_get_float`, `json_get_bool`, `json_stringify`, `json_get_list_str`, `json_get_list_int` | pure |
| `std/csv` | `csv_parse` (RFC 4180), `csv_stringify` | pure |
| `std/toml` | `toml_parse`, `toml_get_str`, `toml_get_int` (flat + `[section]` dot keys) | pure |
| `std/yaml` | `yaml_parse`, `yaml_stringify` (nested dot-key subset) | pure |
| `std/test` | `assert_eq`, `assert_ok`, `assert_err`, `approx_eq`, `assert_snapshot` | pure |
| `std/hash` | `sha256`, `sha512`, `hmac_sha256`, `verify_hmac_sha256`, `const_time_eq` | pure |
| `std/time` | `unix_time_ms`, `format_iso8601`, `parse_iso8601`, `add_seconds`, `diff_ms`, `set_mock_clock_ms`, `clear_mock_clock` | pure |
| `std/fs` | `read_file`, `write_file`, `exists`, `list_dir`, `mkdir_all`, `remove_file` | `fs.read`, `fs.write` |
| `std/env` | `env_get` | `env.read` |
| `std/http` | `resp_json`, `resp_text`, `resp_with_cors`, `resp_sse` *(pure)*; `http_get`, `http_post`, `http_request`, `http_get_headers`, `http_post_json`, `http_fetch`, `http_fetch_retry`, `http_batch` *(requires `--features http`)* | `net.http` *(client calls)* |
| `std/regex` | `regex_match`, `regex_find`, `regex_find_all`, `regex_replace`, `regex_captures` *(requires `--features regex`)* | pure |
| `std/sqlite` | `db_exec`, `db_query`, `db_exec_params`, `db_query_params` *(requires `--features sqlite`; `:memory:` persists per VM run)* | `db.sqlite` |
| `std/wasm` | `wasm_call_i64`, `wasm_call_str`, `wasm_call_f64`, `wasm_call_f64_list`, `wasm_call_bytes` *(requires `--features wasm`; fuel- & `64 MiB` memory-limited ABI)* | `wasm.exec` |
| `std/ai` | `cosine_similarity` *(pure)*; `ai_complete`, `ai_json` *(requires `--features ai`)* | `net.http` *(LLM calls)* |

*(Pass `--allow-db=<dir|:memory:>` or `--allow-wasm=<dir>` on the CLI, or configure `allow_db` / `allow_wasm` in `flow.toml`. Rebuild with `--features full` to enable all 7 optional Cargo features at once — `regex`, `http`, `sqlite`, `wasm`, `ai`, `tls`, and `crypto`. In default zero-dependency builds, disabled functions return a typed `Err(...)` naming the required Cargo feature. SQLite disables `ATTACH DATABASE` (`SQLITE_LIMIT_ATTACHED = 0`), HTTP/AI enforce `FLOW_HTTP_TIMEOUT_MS` (`15 s` default), a `4 MB` body cap, DNS-pinned `PinnedResolver` SSRF protection, cross-origin credential stripping, and per-hop redirect checks (max 5), and the VM uses checked `i64` arithmetic returning `R001` on overflow.)*

### Polyglot Subprocess Interop (`extern "cmd:..."`, `cmd-raw:`, `cmd-worker:`)
```text
extern "cmd:python worker.py" fn py_score(text: String) -> Result<String, String>
  require len_str(text) > 0
```
- `cmd:` sends arguments as a JSON array to `stdin` (threaded writer prevents deadlocks) and strictly validates `stdout` JSON against the declared return type (`Record`, `List`, `Map`, `Result`, rejecting `NaN`/`Infinity`).
- `cmd-raw:` passes a raw string payload without JSON wrapping; `cmd-worker:` keeps a persistent NDJSON worker process pooled across calls with automatic crash/timeout respawn.
- Subprocesses run with `env_clear()`, `cmd_timeout_ms` (or `[extern.<name>] timeout_ms` in `flow.toml`), and a `4 MB` stdout cap.
- Requires `--allow-ffi="cmd:*"` (or matching entry in `flow.toml`).
- Closures are disallowed across `extern fn` boundaries (`T019`).

---

## 5. Common Diagnostic Codes

| Code | Category | Meaning |
| :--- | :--- | :--- |
| `E001–E004` | `LexError` | Invalid char, unterminated comment/string, bad escape |
| `P001–P008` | `ParseError` | Missing newline (`P001`), chained comparison (`P004`), bad pattern (`P007`), max nesting depth `32` (`P008`) |
| `M001–M002` | `ImportError` | Module not found (`M001`), circular import (`M002`) |
| `T001–T005` | `TypeError` | Unknown type, mismatch, arity, duplicate decl, non-Bool contract |
| `T007` | `TypeError` | Undefined identifier (includes `"replacement": "()"` for `Unit` and `std/*` hints) |
| `T012–T014` | `TypeError` | Inference failure, invalid `?`, non-exhaustive `match` (lists missing variants) |
| `T017–T019` | `TypeError` | Direct record cycle, unknown variant, closure across `extern fn` |
| `T020–T026` | `TypeError` | `let mut` rules (`T020`–`T021`), `loop max` (`T022`), `pure` (`T023`), `memo` (`T024`), taint firewall (`T025`), `sandbox` (`T026`) |
| `C001–C004` | `ContractViolation` | `require` (`C001`), `ensure` (`C002`), record invariant (`C003`), fuel bound `ensure fuel <= N` (`C004`) |
| `R001–R011` | `RuntimeError` / `ReplayError` | Overflow/div/mod zero (`R001`), OOB / `range()` cap `1,000,000` (`R002`), assert (`R003`), stack/re-entry depth `24` (`R005`), extern (`R006`), fuel limit incl. `range()` (`R007`), memory budget (`R008`), wall-clock timeout (`R009`), replay trace mismatch (`R010`), unmocked `dry_run` extern (`R011`) |
| `I001` | `IOError` | CLI file not found |

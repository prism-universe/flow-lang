# Flow Language Specification — v1.0.0

**Status:** Stable (`1.x`, current `1.5.0`) · **License:** Apache-2.0 · **Reference Compiler:** `flow-rs` (zero external Cargo deps; `std` + OS entropy APIs)

---

## 1. Design Philosophy
Flow is a statically typed, contract-verified, capability-sandboxed language built for **humans and AI agents**:
- **Zero semicolons**, **zero `null`**, **zero exceptions**, **zero implicit coercions**.
- **Header-level contracts (`require` / `ensure`)** verified statically (interval + relational analysis) and enforced at runtime (including `?` early exits).
- **Deny-by-default sandboxing**: OS side effects return `Err("Permission denied: ...")` through `Result<T, E>`.
- **Machine-applicable diagnostics**: structured `--json` errors with exact spans, hints, and `"replacement"` patches.

## 2. Lexical & Syntactic Rules
- UTF-8 source (leading BOM `\u{feff}` stripped).
- Comments: `// line` and `/* block */`.
- Keywords: `fn`, `let`, `mut`, `for`, `in`, `loop`, `break`, `continue`, `type`, `enum`, `extern`, `match`, `test`, `import`, `require`, `ensure`, `if`, `else`, `true`, `false` (plus contextual `pure`, `memo`, `sandbox`, `dry_run`, `max`, and `..` copy-on-update).
- Statement separation: newline-delimited (no semicolons). Multi-line pipelines permit `|>` on a new line.
- Lambdas: `|x| => expr` or `|x: Int, y: Int| => { ... }` (bidirectional parameter type inference).
- Unit value: `()` (never `Unit` as a value expression).
- Records: `type User { name: String, age: Int }` (generic `type Box<T> { value: T }`, copy-on-update `User { ..u, age: 37 }`, and declarative invariants `require ...` checked via `C003`).
- Built-in networking records: `HttpReq { method, path, query, headers, body, request_id }` (auto-tainted in `T025`), `HttpResp { status, headers, body }`, and `WsMsg { text, path, request_id }` (auto-tainted in `T025`).
- Algebraic Data Types: `enum Option<T> { Some(T), None }` with exhaustive `match` checking.
- Error propagation: `expr?` inside `Result<T, E>` functions (disallowed inside contracts, `T013`).
- Structured loops & mutability: local `let mut` / reassignment (`T020`, `T021`), fuel-metered `for x in xs` (with zero-alloc `range(a, b)`), and bounded `loop max N { ... } else { ... }` (`T022`).
- Purity, memoization & sandboxing: `pure fn` (`T023`), effect-proven `memo fn` (`T024`), `ensure fuel <= N` (`C004`), monotonic `sandbox(...) { ... }` (`T026`), speculative `dry_run { ... }` (`R011`), and provenance/taint firewall (`T025`, `trust(val, "reason")`).
- Testing: top-level `test "description" { ... }` blocks executed by `flow test`.

## 3. Type System
- Primitives: `Int` (64-bit signed), `Float` (IEEE 754 `f64`), `String` (UTF-8), `Bool`, `Unit`.
- Containers: `List<T>`, `Map<String, V>` (immutable sorted map), records (`type`), generic ADTs (`enum`), built-in `Result<T, E>`.
- Functions: `(T1, T2) -> R`.
- **Strictness:** No implicit `Int` ↔ `Float` coercion (`T002`). Generics are erased after static checking.

## 4. Static Contract Prover Guarantees
- `require` and `ensure` expressions must have type `Bool` (`T005`).
- Static evaluation & bounds:
  - Constant folding (`C001`/`C002` caught at compile time).
  - Flow-sensitive `IntRange` intervals with sign/non-zero tracking.
  - Relational ordering graph (`RelEnv` over `<=`, `<`, `==` with transitive closure) + branch-sensitive postcondition proving (e.g., `clamp(v, lo, hi)` with `require lo <= hi; ensure result >= lo && result <= hi` is statically **`proven`**).
  - Non-negative / literal `len(xs)` and `len_str(s)` bounds and `match` arm interval joining.
  - **Soundness hardening (`1.0.1`):** `RelEnv` facts are invalidated on variable rebinding / shadowing inside `let`, and `IntRange::add`/`neg` guard against wrapping `i64` overflow (`i64::MAX + 1`, `-i64::MIN`).
- **Proven-contract elision:** Statically `"proven"` `ensure` clauses are elided from compiled bytecode (while `require` and unproven `ensure` clauses stay enforced at runtime).
- **Interprocedural `ensure` summaries:** Parameter-independent `ensure` bounds on `Int`-returning functions propagate into caller `IntRange` environments for static `require` checking.
- Any contract not statically proven remains enforced at runtime.

## 5. Capability Sandbox Model
All side effects are **denied by default** unless granted via CLI flags or `flow.toml`:

| Capability Tag | Triggering APIs | CLI Flag / `flow.toml` Key |
| :--- | :--- | :--- |
| `fs.read` | `read_file`, `exists`, `list_dir` | `--allow-read=<dir>` / `allow_read` |
| `fs.write` | `write_file`, `mkdir_all`, `remove_file` | `--allow-write=<dir>` / `allow_write` |
| `net.http` | `http_get`, `http_post`, `http_request`, `http_get_headers`, `http_post_json`, `http_fetch`, `http_fetch_retry`, `http_batch`, `ai_complete`, `ai_json` | `--allow-net=<host>` / `allow_net` |
| `env.read` | `env_get` | `--allow-env=<KEY>` / `allow_env` |
| `ffi.call` | `extern fn` / `extern "cmd:..."` | `--allow-ffi=<pat>` / `allow_ffi` |
| `db.sqlite` | `db_exec`, `db_query`, `db_exec_params`, `db_query_params` | `--allow-db=<dir\|:memory:>` / `allow_db` |
| `wasm.exec` | `wasm_call_i64`, `wasm_call_str`, `wasm_call_f64`, `wasm_call_f64_list`, `wasm_call_bytes` | `--allow-wasm=<dir>` / `allow_wasm` |

- Paths are canonicalized before prefix matching to block `../` traversal.
- Execution fuel is bounded via `--max-steps=<N>` / `max_steps` (`R007`), memory allocations via `--max-mem-mb=<N>` / `max_mem_mb` (`R008`), wall-clock time via `--timeout-ms=<N>` / `timeout_ms` (`R009`), `max_reentry_depth` is capped at `24` (`R005`), and `range()` is capped at `1,000,000` elements (`R002`) while charging fuel (`R007`).
- HTTP/AI clients disable automatic redirects, enforce `http`/`https`-only schemes and strict numeric ports (`1..=65535`), pin DNS resolution via `PinnedResolver` (`ureq::Agent::with_parts`, eliminating DNS-rebinding TOCTOU), re-check every redirect hop (max 5), strip `Authorization`/`Proxy-Authorization`/`Cookie` cross-origin, refuse `https→http` downgrades, enforce `FLOW_HTTP_TIMEOUT_MS` (default `15,000 ms`, clamped `100..=120,000 ms`) and a `4 MB` response-body cap, and block loopback/`0.0.0.0/8`/RFC1918/CGNAT/link-local/metadata/`198.18.0.0/15`/multicast/`240.0.0.0/4`/ULA targets under wildcard allowlists.
- `flow serve` validates `handler_name` and `ws_handler_name` at startup and executes handlers over startup-verified `FLB2` payloads inside fresh per-request `FlowVM`s with smuggling defenses, bounded chunked decoding, Slowloris header/body and TLS pre-handshake deadlines, bounded worker pools (`503`), per-IP rate limiting (`429`), bounded keep-alive, `HEAD`/`204`/`304` rules, `X-Request-Id` echo/generation, `X-Content-Type-Options: nosniff`, `/healthz` & Prometheus `/metrics`, redacted `.req.json` failure sidecars, OS signal graceful drain, optional native TLS 1.3 (`--features tls`), and RFC 6455 WebSocket upgrade/framing (`--ws-fn=<name>`, strict masking & base64 padding checks, fragmented reassembly, close codes `1002`/`1007`/`1008`/`1009`, dedicated `active_ws` cap, `MAX_WS_MSGS = 10_000`, per-message rate limits).
- SQLite disables `ATTACH DATABASE` (`SQLITE_LIMIT_ATTACHED = 0`, fail-closed) so SQL cannot escape `:memory:` or `--allow-db` directories.
- `extern "cmd:..."` enforces a timeout (`FLOW_CMD_TIMEOUT_MS`, default `5,000 ms`) with `kill()` and a `4 MB` stdout cap.
- `std/wasm` fuel is configurable via `FlowVM.wasm_fuel` / `set_wasm_fuel()` (default `1,000,000`) and linear-memory growth via `FlowVM.wasm_max_mem_bytes` / `set_wasm_max_mem_bytes()` (default `64 MiB`, enforced via `wasmi::StoreLimitsBuilder` across all 5 `wasm_call_*` functions).
- Signed Proof-Carrying Bytecode (`FLB2` + optional 101-byte `FSIG` Ed25519 trailer behind `--features crypto`) provides verified author provenance via `flow keygen`, `flow build --sign`, `flow verify --pubkey=`, and `flow run --pubkey=`; `flow verify` auto-verifies any present `FSIG` trailer and enforces `--strict-policy`.
- VM integer arithmetic uses `checked_*` returning `R001` on overflow; direct self tail calls reuse stack frames (`OpCode::TailCall`) while still burning fuel (`R007`) and checking `require`.
- `flow verify` emits tamper-evident Trust Receipts (`source_sha256`, `fuel_bounded`, `external_escape`, `contracts`); `--strict-policy` fails closed before execution on undeclared capabilities.

## 6. `flow.toml` & `flow.lock` Schemas
```toml
[project]
name = "my-flow-app"
version = "0.1.0"

[sandbox]
allow_read = []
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

# Optional test-only virtual environment mocks (activated via flow test --virtual-env):
# [test.mocks.fs]
# "config.txt" = "mock-value"
# [test.mocks.env]
# API_MODE = "staging"
# [test.mocks.http]
# "https://api.example.com/health" = "{\"ok\":true}"

# Optional per-extern override:
# [extern.analyze]
# timeout_ms = 10000
```

`flow.lock` records each package's `name`, `source`, `sha256`, `capabilities`, and `ffi`. `flow add` never runs `postinstall` scripts and blocks silent capability escalation unless `--trust` is passed.

## 7. Diagnostic Code Ranges & CLI Exit Codes (Frozen)
| Range | Kind | Meaning |
| :--- | :--- | :--- |
| `E001–E004` | `LexError` | Invalid token, unterminated comment/string, bad escape |
| `P001–P008` | `ParseError` | Missing newline, chained comparison, malformed pattern, max expression nesting depth `32` (`P008`) |
| `M001–M002` | `ImportError` | Module not found (`M001`), circular import (`M002`) |
| `T001–T026` | `TypeError` | Type mismatch, undefined ident (`T007`), inference (`T012`), `?` (`T013`), exhaustiveness (`T014`), cycle (`T017`), FFI closure (`T019`), `let mut` rules (`T020`–`T021`), `loop max` (`T022`), `pure` (`T023`), `memo` (`T024`), taint firewall (`T025`), `sandbox` (`T026`) |
| `C001–C004` | `ContractViolation` | `require` (`C001`), `ensure` (`C002`), record invariant (`C003`), fuel bound `ensure fuel <= N` (`C004`) |
| `R001–R011` | `RuntimeError` / `ReplayError` | Overflow/div/mod zero (`R001`), OOB / `range()` cap `1,000,000` (`R002`), assert (`R003`), depth `24` (`R005`), extern (`R006`), fuel limit incl. `range()` (`R007`), memory budget (`R008`), wall-clock timeout (`R009`), replay mismatch (`R010`), unmocked `dry_run` extern (`R011`) |
| `I001` | `IOError` | CLI file/path not found |

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | Runtime error or test failure |
| `2` | CLI usage, invalid flag, or missing file (`I001`) |
| `3` | Static error (lex/parse/import/type/static `C001`–`C004`, or `fmt --check` diff) |
| `4` | Sandbox policy (`--strict-policy`) or `.flb` integrity / Ed25519 signature refusal |
| `5` | Deterministic replay trace mismatch (`R010`) |

## 8. Compatibility Guarantee
Minor versions (`1.x.y`) will not break valid v1.0.0 Flow syntax, diagnostic code meanings, `flow.toml` / `flow.lock` keys, or `--json` output fields.

# Changelog

All notable changes to **Flow (`flow-lang`)** are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]
### Added
- **CLI polish (`flow-rs/src/cli/`):**
  - Added dedicated `Networking & Security` help group (`serve`, `replay-http`, `trace`, `keygen`) and `Global flags:` section in `flow --help`, plus descriptions for every flag (incl. `webhook` / `edge-proxy` in `--template=`).
  - Zero-dependency ANSI color styling (`output.rs`, `ColorMode::enabled()` honoring `--color=auto|always|never` and `NO_COLOR`).
  - Space-separated flag parsing (`--port 8080`, `--out out.flb`) alongside `--flag=val`, plus global `-q`/`--quiet` and `-v`/`--verbose` flags.
  - Compact `READY` startup banner in `flow serve`; `SIGNED` / `UNSIGNED` / `PRESENT (unverified)` badges and `-v` per-contract `[PROVEN]`/`[RUNTIME]` list in `flow verify`.
  - Upgraded `flow repl` with multi-line `{`/`(`/`[` balance and `:help`, `:type`, `:load`, `:reset`, `:clear`, `:q` commands.
  - Smart `flow replay-http` defaults (auto-discovers sibling `<id>.trace.json`, reads sibling `flow.toml` policy, `-v` prints trace note).
  - `flow doctor` now scans top-level and `src/` `.fl` files for `missing_features` and prints slim-vs-full install hints.
- **Tests:** Added `test_cli_polish_help_colors_space_flags_repl_and_doctor` in `cli_robustness_tests.rs` (**127 default / 132 incl. live `http`+`crypto`+`wasm` suites, 0 warnings**).

## [1.5.0] — 2027-01-03
### Added
- **Zero-dependency RFC 6455 WebSocket upgrade & framing (`flow-rs/src/ws.rs`, `flow serve --ws-fn=<name>`):**
  - Self-contained FIPS 180-4 SHA-1 for `Sec-WebSocket-Accept` (verified against RFC 6455 §1.3 test vector), strict RFC 4648 base64 padding-bit validation, `101 Switching Protocols`, 7/16/64-bit frame encode/decode, strict client masking enforcement, fragmented `Text`/`Continuation` reassembly, RFC 6455 close codes (`1002`, `1007`, `1008`, `1009`), `Ping`→`Pong`, dedicated `active_ws` cap (`(max_conns / 2).clamp(1, 8)` preventing HTTP worker starvation), `MAX_WS_MSGS = 10_000`, and per-message rate limiting.
  - Built-in `WsMsg { text, path, request_id }` record auto-tainted in the `T025` firewall.
- **Ed25519 signed `.flb` bundles (`--features crypto`, included in `full`):**
  - Reuses cached `aws-lc-rs` (`features = ["prebuilt-nasm"]`, zero NASM install required on Windows).
  - Backward-compatible 101-byte `FSIG` trailer (`magic + alg + 32B pubkey + 64B Ed25519 sig`) over the full `FLB2` core; double-signing refused.
  - New CLI workflow: `flow keygen [--out=<prefix>] [--json]` (no-clobber `create_new(true)`, Unix `0600` key perms), `flow build <file.fl> --sign=<key_file>`, `flow verify <file.flb> [--pubkey=<file_or_hex>] [--strict-policy]` (auto-verifies present `FSIG` even without `--pubkey`; rejects missing/unreadable pubkey paths explicitly), and `flow run <file.flb> --pubkey=<file_or_hex>`.
- **Richer `std/wasm` ABI & memory-bomb protection (`--features wasm`, `153` total builtins):**
  - Added `wasm_call_f64`, `wasm_call_f64_list` (little-endian `f64` linear memory `(out_ptr << 32) | out_count`), and `wasm_call_bytes` (`List<Int>` validated `0..=255`, `4 MiB` cap), all under `wasm.exec`.
  - Shared `instantiate_wasm_sandbox` attaches `wasmi::StoreLimitsBuilder` (default `64 MiB` configurable via `FlowVM::set_wasm_max_mem_bytes`, table/instance caps) across all 5 `wasm_call_*` functions.
- **Explicit `.flb` & trace ABI migration diagnostics:** Clear version/rebuild/upgrade diagnostics for `FLB1`, older/newer `FLB` format versions, compiler mismatches, and missing/legacy/`>1` trace `schema_version`.
- **Slim vs. full auto-detection hints:** `missing_features_for_builtins` + `format_feature_install_hint` surfaced in `flow verify --json` (`"missing_features"`) and human `flow verify` output (zero false positives on pure `std/ai` and `std/http` helpers).
- **Tests:** Added `ws_and_provenance_tests.rs` (9), `crypto_flb_tests.rs` (1, `--features crypto`), and `wasm_abi_live_tests.rs` (1, `--features wasm` hand-assembled binary module testing `f64`, `f64_list`, `bytes`, and `ResourceLimiter` `memory.grow` refusal) — **126 default / 131 across feature suites passing, 0 warnings**; `flow-wasm`, `flow-py`, and `--features tls` build cleanly with 0 warnings.

### Fixed
- `flow serve` now validates `handler_name` and `ws_handler_name` at startup and sets pre-handshake read/write timeouts on raw `TcpStream` before `rustls::StreamOwned::new`.
- `http_fetch_retry` now retries `502`/`503`/`504`/transport errors only for idempotent methods (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`); `POST`/`PATCH` retry only explicit `429`.
- `http_batch` now charges VM fuel (`100 * urls.len()`, `R007`) and respects `VirtualEnv` / `dry_run` mocks.
- `resp_with_cors` strips `\r`/`\n`/`\0` from `allow_origin` directly.
- Included `tls` and `crypto` in `full` feature profile (`flow-rs/Cargo.toml`) so `flow-full` release binaries support signing, verification, and TLS 1.3 out of the box.

## [1.4.8] — 2027-01-02
### Added
- **Hardened zero-dependency HTTP/1.1 server (`flow serve`, `flow-rs/src/server.rs`):** Pure `std::net::TcpListener` runtime executing compiled handlers (`fn handle(req: HttpReq) -> HttpResp`) with startup-verified `FLB2` payload caching (`extract_verified_flb`) and a fresh isolated `FlowVM` per request (zero cross-request leaks, zero `Rc` sharing).
  - Protocol & DoS hardening: strict `HTTP/1.0`/`1.1` (`505`), RFC 9110 header name (`tchar`) and control-char validation, duplicate `Content-Length`/`Host` rejection (`400`), required `Host` on `HTTP/1.1`, `TE`+`CL` smuggling rejection (`400`), `%00` target rejection, bounded `Transfer-Encoding: chunked` decoding, overall wall-clock header/body deadlines (Slowloris protection), bounded worker pool + queue (`--workers=`, `503` + `Retry-After: 1`), bounded per-IP token-bucket rate limiter (`--rate-limit=`, `429` + `Retry-After: 1`, `10_000`-IP cap with stale/LRU eviction), bounded HTTP/1.1 keep-alive (up to 64 reqs/conn, silent idle timeout close, `--no-keep-alive`), `HEAD`/`204`/`304` body suppression, CRLF header stripping, default `X-Content-Type-Options: nosniff`, and zero-dep OS signal graceful drain (`SIGINT`/`SIGTERM` / Windows `SetConsoleCtrlHandler`).
  - Observability & replay: `GET /healthz` (JSON), Prometheus `GET /metrics`, `X-Request-Id` echo/generation, structured JSON access logs, `--record-failures=<dir>` emitting both `<id>.trace.json` and secret-redacted `<id>.req.json` sidecars (with `body_sha256`), `flow trace inspect <trace.json> [--json]`, and `flow replay-http <req.json> <file.fl> [--body=<str|@path>] [--replay=<trace.json>] [--json]`.
  - Built-in `HttpReq` & `HttpResp` records; `HttpReq` parameters are automatically tainted in the `T025` firewall (blocking unsanitized SQLi/SSRF/path-traversal).
- **Optional native TLS 1.3 serving (`--features tls`):** Unified `ConnStream` (`Plain`/`Tls`) reusing cached `rustls` (`builder_with_provider(aws_lc_rs::default_provider())`) and `rustls-pki-types` (`PemObject`) for `--tls-cert=` / `--tls-key=` without adding default dependencies.
- **Outbound HTTP hardening & concurrency (`--features http`, `stdlib_ext.rs`):**
  - True DNS-pinned SSRF protection via `check_net_resolve_pinned_addrs` and a custom `PinnedResolver` plugged into `ureq::Agent::with_parts` (eliminates DNS-rebinding TOCTOU).
  - Restricted schemes to `http`/`https`, strict numeric ports (`1..=65535`), blocked `0.0.0.0/8`, multicast (`224.0.0.0/4`), benchmarking (`198.18.0.0/15`), and reserved (`240.0.0.0/4`) ranges under wildcard allowlists.
  - Cross-origin redirects strip `Authorization`, `Proxy-Authorization`, and `Cookie` headers and refuse `https://` → `http://` downgrades; `http_fetch` metadata map now adds `url` and `retry_after`.
  - `http_fetch_retry` (bounded `1..=5`, retries `429`/`502`/`503`/`504` and transient errors respecting `Retry-After` and `vm.deadline`).
  - `http_batch(urls, max_concurrency)` (`std::thread::scope`, max `32` URLs / `8` workers, order-preserving, full SSRF/redirect checks).
- **Pure zero-dep networking & webhook helpers (`150` total builtins, `25` modules):**
  - `std/url`: `url_query_params_all`, `form_encode`, `parse_cookies`, `route_match` (`:param` & `*rest`), and protocol-relative `url_join` fix.
  - `std/http`: pure `resp_json`, `resp_text`, `resp_with_cors`, and `resp_sse` (usable under `deny_all()`).
  - `std/hash`: `const_time_eq` and `verify_hmac_sha256` (constant-time, strips optional `sha256=` prefix).
  - Automatic secret-key redaction (`[REDACTED]`) in `std/log`, `flow trace inspect`, and `.req.json` sidecars; expanded `is_secret_key` for `api_key`, `x_api_key`, `private_key`, `access_key`, `jwt`, and `session*`.
- **Tests:** Added `tier1_networking_tests.rs` (9), `phase_n2_networking_tests.rs` (3), `phase_n3_networking_tests.rs` (3), and live loopback `http_client_live_tests.rs` (3 under `--features http`) — **117 default / 120 incl. live `--features http` tests passing, 0 warnings**; `flow-wasm`, `flow-py`, and `--features tls` build cleanly with 0 warnings.

### Fixed
- Preserved auto-tainted `req: HttpReq` entries in `checker.rs::check_fn_decl` by moving `saved_taint = std::mem::take(&mut self.taint_env)` before the parameter loop.
- Added `#[cfg(not(target_arch = "wasm32"))]` on `server.rs::next_req_id()` and kept `flow-wasm` zero-dep clean.

## [1.4.5] — 2027-01-02
### Added
- **Trust hardening & daily-driver ergonomics:** Comment-preserving `flow fmt`, exact binary-search fuzzer shrinking, advisory `gate` vs `--strict-fmt`, overflow warnings, `VirtualEnv` `list_dir`/`mkdir_all`, generic `fn` & `type` records, structured `std/http` helpers (`http_get_headers`, `http_post_json`, `http_fetch`), reverse `flow bind --from-py=` / `--from-dts=`, and `flow init --template=webhook|edge-proxy|worker`.
- **Hybrid ergonomics & record invariants:** `let mut` & local reassignment (`T020`, `T021`), record copy-on-update (`Type { ..base, field: val }`), fuel-metered `for x in xs` (zero-alloc `range(a, b)` fast path), bounded `loop max N { ... } else { ... }` (`T022`), and declarative record invariants (`type Port { value: Int; require ... }`, `C003`, proven elision, JSON validation & schema bounds).
- **Language superpowers & `FLB2`:** `ensure fuel <= N` (`C004`, `LoadFuelUsed`), enforceable `pure fn` (`T023`), effect-proven `memo fn` (`T024`, bounded 4096-entry FIFO, `NaN` bypass), monotonic `sandbox(...) { ... }` (`T026`, `CapabilityPolicy::narrow`), speculative `dry_run { ... }` (`DryRunResult<T>`, virtual FS overlay, `R011`), zero-cost provenance/taint firewall (`T025`, `trust(val, "reason")`, `flow.toml` `taint_check`), and `FLB2` bytecode (opcodes `38..=44`).

## [1.4.0] — 2027-01-01
### Added
- **Contract-driven fuzzing & automatic shrinking (`flow-rs/src/fuzzer.rs`, `flow test --fuzz`):** Zero-dep deterministic `SplitMix64` fuzzer using `require` `IntRange` hints and readable small boundaries before `i64::MAX`/`i64::MIN`, shrinking failing `Int`, `Float`, `String`, and `List<T>` inputs and printing copy-pasteable `test "<fn>_regression_<code>" { ... }` blocks (`--fuzz-iters`, `--seed`).
- **Verified counterexample witnesses (`flow verify` / `verify --json`):** Runs bounded `deny_all()` witness search on pure functions with unproven (`runtime`) `ensure` clauses and emits `"counterexamples"` only when a concrete failing input is verified.
- **Repo-wide symbol map & reverse impact trace (`flow map`, `flow deps`):** `flow map [dir] [--json]` dumps types, enums, functions, contracts, effects, tests, and capabilities; `flow deps <fn_name> [dir] [--json]` walks the inverted `effects.rs` call graph backward to show impacted callers and tests.
- **Deterministic micro-benchmarking (`flow bench`):** `flow bench <file.fl> [--fn=<name>] [--arg=<json>] [--iters=<N>] [--json]` reports `min/median/mean/max ms` and exact deterministic VM `fuel_steps`.
- **Deterministic virtual environment (`flow test --virtual-env`):** In-memory `VirtualEnv` overlay (`[test.mocks.fs]`, `[test.mocks.env]`, `[test.mocks.http]` in `flow.toml`) isolating `read_file`, `write_file`, `exists`, `remove_file`, `env_get`, and `http_*` from disk and network.
- **Snapshot / golden testing (`std/test` `assert_snapshot` + `flow test --update-snapshots`):** Adds `assert_snapshot(name: String, value: String) -> Unit` (`134` total builtins) storing LF-normalized files under `__snapshots__/<stem>/<name>.snap`.
- **Tests:** Added `flow-rs/tests/superpowers_tests.rs` (5 integration tests; **78 default / 85 `--features full`** Rust tests across 16 suites).

## [1.3.0] — 2027-01-01
### Added
- **Modular CLI (`flow-rs/src/cli/`):** Split monolithic `main.rs` (`1,220` → `9` lines) into `help.rs` (single `COMMANDS` registry), `args.rs` (per-command flag validation, empty-value rejection, Levenshtein `"Did you mean?"` hints, per-subcommand `--help`/`-h`), `output.rs` (`NO_COLOR` / `--color=auto|always|never`), `docs_cmd.rs`, and `workflow_cmd.rs`. Kept inside the binary crate so `flow-wasm` stays zero-bloat.
- **Standardized CLI exit codes (`0`–`5`):** `0` success, `1` runtime error/test failure, `2` CLI usage/invalid flag/missing file (`I001`), `3` static error (lex/parse/import/type/static `C001`–`C002`, or `fmt --check` diff), `4` sandbox policy (`--strict-policy`) or `.flb` integrity refusal, `5` deterministic replay mismatch (`R010`).
- **Compiler-generated onboarding & offline docs:**
  - `flow guide [--ai|--compact|--json]` emitting syntax rules, real gotchas, and **only** modules/features compiled into the active binary (clearly noting `std/ai` `cosine_similarity`-only status on slim builds).
  - `flow explain <CODE> [--json]` (offline lookup from embedded `playground/docs/errors.json`, case-insensitive).
  - `flow doc [module|builtin] [--json]` (live signatures/capabilities/feature flags + embedded `modules.json`, shorthand `flow doc map` supported).
- **Project templates & agent bootstrap:** `flow init [dir] [--template=cli|pipeline|worker|api] [--agent]` (generates `worker.py` for `worker`, and `AGENTS.md` from live `flow guide --ai` output with `--agent`).
- **Daily-driver CI/agent workflows:**
  - `flow fmt <file.fl> --check` (BOM-safe non-mutating check exiting `3` on diff).
  - Directory-aware `flow test [file.fl|dir] [--filter=<substr>] [--changed] [--json]` with SHA-256 + transitive local-import hash caching in `.flow-cache/test-hashes.json` (cache skipped automatically when `--filter` is active).
  - `flow gate [file.fl|dir] [--strict-policy] [--json]` running `fmt --check` → `check` → `verify` → `test`.
  - `flow watch <file.fl|dir> [--run|--test|--verify|--check]` (zero-dep 250 ms mtime polling loop).
  - `flow doctor [dir] [--json]` (variant, features, `PATH` shadowing, `flow.toml`, `flow.lock`, `extern` executables).
  - `flow completions <powershell|bash|zsh|fish>` generated directly from `COMMANDS`.
- **Tests:** Added `flow-rs/tests/cli_robustness_tests.rs` (6 integration tests; **73 default / 80 `--features full`** Rust tests across 15 suites).

### Fixed
- `flow test` / `flow gate` now honor `flow.toml` `max_mem_mb` and `timeout_ms` consistently with `flow run`.
- `flow fmt --check` and `flow gate` strip leading UTF-8 BOM (`\u{feff}`) before diffing against canonical formatter output.
- `flow test --changed` no longer poisons `.flow-cache/test-hashes.json` when combined with `--filter`.
- `flow doctor` fails fast with exit code `2` when the target directory does not exist.
- Empty flag values (`--out=`, `--fn=`, `--arg=`, `--record=`, `--replay=`) are rejected cleanly with exit code `2`.

## [1.2.0] — 2027-01-01
### Added
- **Hardened polyglot interop (`interop.rs`):** Quote-aware `split_cmd_argv`, `env_clear()` subprocess isolation (forwarding minimal OS essentials plus explicit `--allow-env` keys), threaded stdin writer (fixes `> 64 KB` pipe deadlocks), strict JSON boundary (`NaN`/`Infinity` and closures rejected), recursive JSON validation for `List<T>`, `Map<String, V>`, `Record` (canonical order, missing/extra fields rejected), and `Result<T, String>`, explicit `cmd-raw:` scheme, persistent NDJSON `cmd-worker:` pool with automatic crash/timeout respawn, and `flow.toml` `[extern.<name>]` + `cmd_timeout_ms`.
- **Zero-rewrite entrypoints:** `flow run <file.fl> --fn=<name> --arg=<json> [--json]` (handles single-`List<T>` ambiguity cleanly) and `flow bind <file.fl> --pyi|--dts|--json-schema` (`flow-rs/src/bind.rs`).
- **Resource envelope (`R008`, `R009`):** Cumulative allocation cap `--max-mem-mb=<N>` (`max_mem_mb` in `flow.toml` / `flow-py`) and periodic wall-clock deadline `--timeout-ms=<N>` (`timeout_ms`, guarded for `wasm32`).
- **Deterministic record & offline replay (`--record` / `--replay`, `R010`):** Zero-dep `trace.rs` captures `clock`, `uuid`, `fs.read`, `fs.exists`, `fs.list_dir`, `env.read`, and `extern` with `args_sha256` (no plaintext request args on disk); replays bit-for-bit offline under `deny_all()` and fails fast on drift.
- **Transitive per-function effect inference (`effects.rs`):** Fixed-point call-graph analysis (including mutual recursion and first-class HOF references, respecting parameter shadowing) surfaced in `flow inspect --json` (`effects`/`pure`), `flow verify --json` (`function_effects`), and LSP hover.
- **Aliased module namespaces:** Contextual `import "./mod.fl" as alias` with hygienic `__mod_<alias>__` AST mangling (preserves bare `import` compatibility and `flow fmt` round-tripping; eliminates `T004` collisions).
- **Proof-Carrying Bytecode (`.flb`, `flb.rs`):** `flow build <file.fl> [--out=<file.flb>]`, `flow verify <file.flb>`, and `flow run <file.flb>` with `FLB1` header, compiler-version check, embedded Trust Receipt JSON, SHA-256 payload digest, and strict `verify_bytecode()`.
- **Flow Language Handbook (`playground/handbook.html`):** Standalone flat IDE handbook (18 verified chapters, 36 CI-executed examples, auto-generated Reference, lazy WASM `Run` + hashed Trust Receipt `Verify` with `source_sha256` and explicit verification-vs-execution separation, `#` anchor copy buttons, CLI command copy boxes for native examples).
- **Tests:** Added `phase_a_interop_tests.rs`, `phase_b_envelope_replay_tests.rs`, `phase_c_effects_modules_tests.rs`, and `phase_d_flb_tests.rs`, plus `docs_sync.rs` Handbook/fallback checks and `abs_int(i64::MIN)` `R001` regression (**67 default / 74 `--features full`** Rust tests).

### Fixed
- **`abs_int(i64::MIN)` overflow:** Switched to `i.checked_abs()`, returning `R001` cleanly.
- **`flow.toml` comment parsing:** Quote-aware `#` comment stripping so `#` inside strings isn't truncated.
- **Playground duplicate fuel dropdown:** Added `[hidden] { display: none !important; }` so `select { display: inline-flex }` no longer overrides `hidden`.
- **Calmer Handbook & Playground chrome:** Subtle hover-revealed `6px` scrollbars, quiet `1px` scroll indicator, and cleaner chapter headings.

### Changed
- Default `max_reentry_depth` adjusted from `32` → `24` (with `#[cold] #[inline(never)]` envelope helpers and `#[inline(never)]` `invoke_extern`) to keep Windows debug stack headroom clean.

## [1.1.1] — 2026-12-31
### Added
- **Self-update (`flow update` / `flow --update`):** Zero-bloat CLI self-updater delegating to `install.ps1` / `install.sh` (`--full`, `--slim`, `--dry-run`) with rename-safe Windows replacement and SHA-256 verification.
- **Universal Python wheels (`abi3-py310` + `sdist`):** Single wheel per OS supporting Python 3.10–3.14+ plus source distribution (`requires-python = ">=3.10"`).

### Fixed
- **Scientific-notation float literals:** Lexer now supports `[eE][+-]?[0-9]+` floats (e.g., `1e-5`, `1.0e300`, `2E+3`).
- **Exact `i64::MIN` literal & unary depth guard:** `-9223372036854775808` now parses cleanly without overflow (`P005`), and `parse_unary` shares `MAX_NESTING_DEPTH = 32` (`P008`) to prevent stack overflow on deeply chained `-` / `!`.
- **JSON parser hardening:** Added `MAX_JSON_DEPTH = 64` cap against deeply nested payloads plus `\b`, `\f`, `\uXXXX`, and UTF-16 surrogate pair decoding (e.g., `\uD83D\uDE00`).
- **Wheels workflow artifact upload:** `.github/workflows/wheels.yml` now builds the `sdist` once on Linux and uploads both `.whl` and `.tar.gz` artifacts.
- **Tests:** Added 3 regression tests in `audit_regressions.rs` and `test_cli_self_update_dry_run` in `trust_and_tco_tests.rs` (**47 default / 54 `--features full`** Rust tests).

## [1.1.0] — 2026-12-31
### Added
- **Tamper-evident Trust Receipts & `--strict-policy`:** `flow verify` now emits a crisp human receipt card and `verify --json` adds `receipt_version: 1`, `source_sha256`, `fuel_bounded`, `max_steps`, `external_escape`, and `unsafe_external_ffi`. Passing `--strict-policy` to `flow verify` or `flow run` fails closed before execution if any required capability is undeclared.
- **Self Tail-Call Optimization (`OpCode::TailCall`):** Direct self tail calls reuse the current stack frame with zero-clone `stack.swap` (still checking `require` and burning `--max-steps` fuel `R007`; disabled whenever a runtime `ensure` must run on return).
- **Browser Playground (`flow-wasm/` + `playground/`):** Zero-dependency C-ABI `wasm32` build (`~592 KB` `.wasm`) deployed to GitHub Pages (`.github/workflows/pages.yml`), flat IDE redesign with custom thin scrollbars and custom `Fuel` dropdown, Trust Receipt tab, lazy-loaded two-column Docs sheet (`Tour`, `Stdlib`, `Errors`, `Python ↔ Flow`), `Ctrl+K` quick-search, `? Explain <code>` buttons, Undo-safe snippet loading, dev-only `examples/export_docs.rs`, and `tests/docs_sync.rs` CI drift gate (`deny_all()` + `200,000` fuel).
- **Stdlib expansion (25 modules, 133 builtins):**
  - New pure zero-dep modules: `std/test` (`assert_eq`, `assert_ok`, `assert_err`, `approx_eq`), `std/toml` (`toml_parse`, `toml_get_str`, `toml_get_int`), and `std/yaml` (`yaml_parse`, `yaml_stringify`).
  - Upgraded `std/csv` to RFC 4180 (`csv_parse` with quoted fields, escaped quotes, embedded newlines) + `csv_stringify`.
  - Extended `std/fs` (`exists`, `list_dir`, `mkdir_all`, `remove_file`), `std/json` (`json_stringify`, `json_get_list_str`, `json_get_list_int`), `std/hash` (`sha512` FIPS 180-4, `hmac_sha256` RFC 2104), and `std/math` (`sin`, `cos`, `log`, `clamp_int`, `clamp_float`).
  - Feature-gated additions: `std/sqlite` parameterized queries (`db_exec_params`, `db_query_params`) and `std/regex` `regex_captures`.
- **Interprocedural `ensure` propagation:** `fn_ensure_return_range` records parameter-independent `IntRange` return summaries so callers catch downstream `require` violations (`C001`) statically.
- **Cross-file LSP go-to-definition:** `textDocument/definition` resolves imported `.fl` files and returns real `file://` URIs.
- **Configurable WASM fuel:** Added `FlowVM.wasm_fuel` (default `1_000_000`) and `set_wasm_fuel()`.
- **Distribution:** PyPI package `prism-flow-lang` (`import flow_lang`, opt-in Trusted Publishing in `wheels.yml`), VS Code extension `prism-flow-lang` (*Flow Language (Prism)*) with automated `.vsix` builds (`vscode.yml`), and idempotent `packaging/update_manifests.py`.
- **Tests:** Added `vm_perf_tests.rs`, `stdlib_gaps_tests.rs`, `item5_tests.rs`, `security_hardening_tests.rs`, `docs_sync.rs`, and `trust_and_tco_tests.rs` (**43 default / 50 `--features full`** Rust tests).

### Changed
- **VM & pipeline performance:** Elided statically `"proven"` `ensure` contracts in `BytecodeCompiler::with_proofs`, boxed `ExternAdapterSpec` and `RecordData` (keeping `Value <= 48 B`), added zero-`Vec` `call_value_1` / `call_value_2` fast paths for higher-order builtins, and cached active frame state (`code`/`base`/`ip`) in `FlowVM::dispatch`. Measured wins: `fib(25)` in-proc `106.63 → 75.73 ms`, `fib(22)` vs Python v0.5 oracle `19.3x → 31.3x`, 10k HOF pipeline `14.14 → 7.84 ms`, `sum_n(500)` runtime contract `1.536 → 0.496 ms`.

### Fixed
- **VS Code LSP `--stdio` crash:** Removed `transport: TransportKind.stdio` from `extension.ts` (which caused `vscode-languageclient` to append `--stdio`) and accepted `--stdio` as a compatibility no-op in `flow lsp`.
- **HTTP/AI timeouts & body cap:** Added `FLOW_HTTP_TIMEOUT_MS` (default `15,000 ms`) and a `4 MB` response-body cap in `std/http` and `std/ai`.
- **Checked `i64` arithmetic:** Switched VM `Add`/`Sub`/`Mul`/`Div`/`Mod`/`Neg` to `checked_*`, returning `R001` cleanly instead of panicking in debug or wrapping in release.
- **Wildcard SSRF IP guard:** Fixed IPv6 bracket & `#fragment` parsing in `extract_url_host` and blocked loopback, RFC1918, CGNAT, link-local/metadata, ULA, IPv4-mapped IPv6, and `localhost`/`*.localhost` under wildcard allowlists.
- **Subprocess safety:** Enforced timeout (`FLOW_CMD_TIMEOUT_MS`, default `5,000 ms`) with `kill()`, threaded pipe draining, and a `4 MB` stdout cap on `extern "cmd:..."`.
- **Re-entry stack safety:** Lowered `FlowVM.max_reentry_depth` from `120` to `32` so deeply recursive higher-order callbacks return `R005` instead of overflowing Windows debug thread stacks.
- **REPL polish:** Updated banner to use `env!("CARGO_PKG_VERSION")` and enabled `.with_proofs(&checker.contract_proofs)`.

## [1.0.1] — 2026-12-30
### Fixed
- **Security:** Disabled SQLite `ATTACH DATABASE` (`SQLITE_LIMIT_ATTACHED = 0`, fail-closed) via `rusqlite` `limits` feature so SQL cannot escape `:memory:` or `--allow-db` directories.
- **Security:** Disabled automatic HTTP redirects (`max_redirects(0)`) and enforced `policy.check_net` on every redirect hop (max 5) in both `std/http` and `std/ai` to prevent SSRF allowlist bypasses.
- **Reliability:** Capped `range()` length at `1,000,000` (`R002`) and charged its count against `--max-steps` fuel (`R007`) to prevent OOM aborts.
- **Prover Soundness:** Invalidated `RelEnv` facts on variable rebinding / bailed out when a local `let` shadows a variable referenced by `ensure`, and hardened `IntRange::add`/`neg` against wrapping `i64` overflow (`i64::MAX + 1`, `-i64::MIN`).
- **Parser Safety:** Added `MAX_NESTING_DEPTH = 32` returning `[P008]` instead of overflowing the main thread stack on adversarial nesting (including Windows debug builds).
- Documentation polish, governance files, and `v1.0.x` package manager manifests.

## [1.0.0] — 2026-12-30
### Added
- Frozen language specification ([`docs/SPEC_v1.0.md`](docs/SPEC_v1.0.md)) locking syntax, types, capabilities, `flow.toml`/`flow.lock`, and diagnostic ranges.
- Relational static contract prover (`RelEnv` ordering graph + branch-sensitive postcondition proving — `clamp(v, lo, hi)` is statically `proven` with zero Z3; `len`/`len_str` bounds; `match` interval joining).
- `flow verify --json` (contracts + capability diff vs `flow.toml`) and `flow fix --write` (auto-applies `FlowError.replacement` patches, BOM-safe).
- `flow-py/` PyO3 bindings (`flow_lang`) with in-process `host_fns`, strict `bool`-vs-`int` validation, and multi-platform wheel CI (`.github/workflows/wheels.yml`).
- Expanded zero-dep `flow lsp`: hover proofs, go-to-definition, document symbols, completion (incl. `import "std/..."`), signature help, token-based rename, semantic tokens, Quick Fix, and formatting — plus VS Code LSP client.
- `std/wasm` linear-memory string ABI (`wasm_call_str`) and `--features ai` (`std/ai`: `cosine_similarity`, `ai_complete`, `ai_json`).
- Package manager manifests (`packaging/`: Scoop, Homebrew, winget + `update_manifests.py`) and static registry prototype (`registry/index.json`).
- Differential cross-verification harness (`flow-rs/scripts/diff_oracle.py`, `11/11` matched vs Python v0.5 oracle).

## [0.6.0] — 2026-12-30
### Added
- Zero-dep stdlib expansion (`std/base64`, `std/bytes`, `std/path`, `std/url`, `std/template`, `std/log`, `std/uuid` with OS entropy, `std/time` ISO-8601 + mock clock, `std/list` additions).
- Optional Cargo feature-gated modules: `--features regex`, `http`, `sqlite`, `wasm`, `full` (+ `--allow-db`, `--allow-wasm`).
- `flow-rs/src/lib.rs` library crate and native Rust integration tests (`flow-rs/tests/`).
- Dual slim + full GitHub Release artifacts and `--full` / `FLOW_VARIANT=full` installer flags.

## [0.5.0] — 2026-12-29
### Added
- Initial Rust port (`flow-rs/`) with flat-stack `Copy`-opcode VM, `--max-steps` fuel limit (`R007`), `flow init`/`fmt`/`test`/`repl`/`inspect`/`add`, `extern "cmd:..."`, `std/map`, deny-by-default sandboxing, and cross-platform installers.
- Frozen Python v0.5 reference oracle (`flow/`, `55/55` tests).

[Unreleased]: https://github.com/prism-universe/flow-lang/compare/v1.5.0...HEAD
[1.5.0]: https://github.com/prism-universe/flow-lang/compare/v1.4.8...v1.5.0
[1.4.8]: https://github.com/prism-universe/flow-lang/compare/v1.4.5...v1.4.8
[1.4.5]: https://github.com/prism-universe/flow-lang/compare/v1.4.0...v1.4.5
[1.4.0]: https://github.com/prism-universe/flow-lang/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/prism-universe/flow-lang/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/prism-universe/flow-lang/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/prism-universe/flow-lang/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/prism-universe/flow-lang/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/prism-universe/flow-lang/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/prism-universe/flow-lang/compare/v0.6.0...v1.0.0
[0.6.0]: https://github.com/prism-universe/flow-lang/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/prism-universe/flow-lang/releases/tag/v0.5.0

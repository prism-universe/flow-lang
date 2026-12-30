# Changelog

All notable changes to **Flow (`flow-lang`)** are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]
### Added
- **Browser Playground (`flow-wasm/` + `playground/`):** Zero-dependency C-ABI `wasm32` build (`~592 KB` `.wasm`) deployed to GitHub Pages via `.github/workflows/pages.yml` (`build`/`deploy` jobs) with Run/Verify/Format/Apply Fix and bytecode disassembly.
- **Stdlib expansion (25 modules, 129 builtins):**
  - New pure zero-dep modules: `std/test` (`assert_eq`, `assert_ok`, `assert_err`, `approx_eq`), `std/toml` (`toml_parse`, `toml_get_str`, `toml_get_int`), and `std/yaml` (`yaml_parse`, `yaml_stringify`).
  - Upgraded `std/csv` to RFC 4180 (`csv_parse` with quoted fields/escaped quotes/embedded newlines) + `csv_stringify`.
  - Extended `std/json` (`json_stringify`, `json_get_list_str`, `json_get_list_int`), `std/hash` (`sha512` FIPS 180-4, `hmac_sha256` RFC 2104), and `std/math` (`sin`, `cos`, `log`, `clamp_int`, `clamp_float`).
  - Feature-gated additions: `std/sqlite` parameterized queries (`db_exec_params`, `db_query_params`, mapped to `db.sqlite`) and `std/regex` `regex_captures`.
- **Interprocedural `ensure` propagation:** `fn_ensure_return_range` records parameter-independent `IntRange` return summaries so callers catch downstream `require` violations (`C001`) statically.
- **Cross-file LSP go-to-definition:** `textDocument/definition` resolves imported `.fl` files and returns real `file://` URIs.
- **Configurable WASM fuel:** Added `FlowVM.wasm_fuel` (default `1_000_000`) and `set_wasm_fuel()`.
- **Distribution:** PyPI distribution renamed to `prism-flow-lang` (`import flow_lang`), opt-in Trusted Publishing in `wheels.yml`, VS Code extension renamed to `prism-flow-lang` (*Flow Language (Prism)*) with automated `.vsix` builds (`vscode.yml`), and idempotent `packaging/update_manifests.py` populated for `v1.0.1`.
- **Tests:** Added `vm_perf_tests.rs`, `stdlib_gaps_tests.rs`, and `item5_tests.rs` (`36` default / `43` `--features full` Rust tests).

### Changed
- **VM & pipeline performance:** Elided statically `"proven"` `ensure` contracts in `BytecodeCompiler::with_proofs`, boxed `ExternAdapterSpec` and `RecordData` (shrinking `Value` to `<= 48 B`), added zero-`Vec` `call_value_1` / `call_value_2` fast paths for higher-order builtins, and cached active frame state (`code`/`base`/`ip`) in `FlowVM::dispatch`. Measured wins: `fib(25)` in-proc `106.63 → 75.73 ms`, `fib(22)` vs Python v0.5 oracle `19.3x → 31.3x`, 10k HOF pipeline `14.14 → 7.84 ms`, `sum_n(500)` runtime contract `1.536 → 0.496 ms`, slim binary `1.93 → 1.92 MB`.

### Fixed
- **Subprocess safety:** Enforced timeout (`FLOW_CMD_TIMEOUT_MS`, default `5,000 ms`) with `kill()`, threaded pipe draining, and a `4 MB` stdout cap on `extern "cmd:..."` calls in `interop.rs`.
- **Re-entry stack safety:** Lowered `FlowVM.max_reentry_depth` from `120` to `32` so deeply recursive higher-order callbacks return `R005` cleanly instead of overflowing Windows debug thread stacks.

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

[Unreleased]: https://github.com/prism-universe/flow-lang/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/prism-universe/flow-lang/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/prism-universe/flow-lang/compare/v0.6.0...v1.0.0
[0.6.0]: https://github.com/prism-universe/flow-lang/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/prism-universe/flow-lang/releases/tag/v0.5.0

# Changelog

All notable changes to **Flow (`flow-lang`)** are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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

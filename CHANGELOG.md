# Changelog

All notable changes to **Flow (`flow-lang`)** are documented here.

## [1.0.0] — 2026-12-30
### Added
- Frozen language specification ([`docs/SPEC_v1.0.md`](docs/SPEC_v1.0.md)) locking syntax, types, capabilities, `flow.toml`/`flow.lock`, and diagnostic ranges.
- **Contract Prover 2.0** (`RelEnv` ordering graph + branch-sensitive postcondition proving — `clamp(v, lo, hi)` is now statically `proven` with zero Z3; `len`/`len_str` bounds; `match` interval joining).
- `flow verify --json` (contracts + capability diff vs `flow.toml`) and `flow fix --write` (auto-applies `FlowError.replacement` patches, BOM-safe).
- **`flow-py/` PyO3 package (`flow_lang`)** with in-process `host_fns`, strict `bool`-vs-`int` validation, and multi-platform wheel CI (`.github/workflows/wheels.yml`).
- Rich zero-dep `flow lsp`: hover proofs, go-to-definition, document symbols, completion (incl. `import "std/..."`), signature help, token-based rename, semantic tokens, Quick Fix, and formatting — plus VS Code LSP client.
- `std/wasm` linear-memory string ABI (`wasm_call_str`) and `--features ai` (`std/ai`: `cosine_similarity`, `ai_complete`, `ai_json`).
- Package manager manifests (`packaging/`: Scoop, Homebrew, winget + `update_manifests.py`) and capability-indexed static registry (`registry/index.json`).
- Differential cross-verification harness (`flow-rs/scripts/diff_oracle.py`, `11/11` matched vs Python v0.5 oracle).

## [0.6.0] — 2026-12-30
### Added
- Zero-dep pure-Rust stdlib batch (`std/base64`, `std/bytes`, `std/path`, `std/url`, `std/template`, `std/log`, `std/uuid` with OS entropy, `std/time` ISO-8601 + mock clock, `std/list` additions).
- Optional Cargo feature-gated modules: `--features regex`, `http`, `sqlite`, `wasm`, `full` (+ `--allow-db`, `--allow-wasm`).
- `flow-rs/src/lib.rs` library crate and native Rust integration tests (`flow-rs/tests/`).
- Dual slim + full GitHub Release artifacts and `--full` / `FLOW_VARIANT=full` installer flags.

## [0.5.0] — 2026-12-29
### Added
- Initial pure-Rust port (`flow-rs/`) with flat-stack `Copy`-opcode VM, `--max-steps` fuel limit (`R007`), `flow init`/`fmt`/`test`/`repl`/`inspect`/`add`, `extern "cmd:..."`, `std/map`, deny-by-default sandboxing, and cross-platform installers.
- Frozen Python v0.5 reference oracle (`flow/`, `55/55` tests).

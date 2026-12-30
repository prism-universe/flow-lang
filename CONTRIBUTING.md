# Contributing to Flow

Thanks for contributing! Keep these three rules in mind:

1. **Zero external Cargo deps in core:** Default `cargo build --release --manifest-path flow-rs/Cargo.toml` uses only Rust `std` and OS entropy APIs (`bcrypt.lib` on Windows, `/dev/urandom` on Unix). Place optional crates behind Cargo features in `flow-rs/Cargo.toml` or separate binding crates (`flow-py/`).
2. **Oracle parity:** `flow/` (Python v0.5) is **frozen** as the differential reference oracle — do all compiler, VM, and tooling work in `flow-rs/` and `flow-py/`.
3. **Zero warnings & tests required:** Open an issue before changing frozen [`docs/SPEC_v1.0.md`](docs/SPEC_v1.0.md) syntax or `--json` schemas. Follow Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`).

## Quick Dev Commands

```sh
# 1. Default zero-dep build & tests
cargo build --release --manifest-path flow-rs/Cargo.toml
cargo test --manifest-path flow-rs/Cargo.toml

# 2. All optional Cargo features (regex, http, sqlite, wasm, ai)
cargo test --release --manifest-path flow-rs/Cargo.toml --features full

# 3. Differential parity vs frozen Python v0.5 oracle
python flow-rs/scripts/diff_oracle.py

# 4. Frozen Python oracle suite
python -m unittest discover -s flow/tests

# 5. PyO3 Python bindings
cd flow-py && maturin build --release && python tests/test_flow_lang.py

# 6. VS Code extension
cd flow-rs/editors/vscode && npm install && npm run compile && npx @vscode/vsce package
```

## Good First Areas
- Trying to break the static contract prover (`flow-rs/src/contracts.rs`) or capability policy (`flow-rs/src/capabilities.rs`) and filing minimal reproducers
- Adding pure-Rust `std/*` tests & examples
- Improving LSP diagnostics, Quick Fix patches, and VS Code UX

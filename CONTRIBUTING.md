# Contributing to Flow

Thanks for contributing! Keep these three rules in mind:

1. **Zero-dep core:** Default `cargo build --release --manifest-path flow-rs/Cargo.toml` must stay **100% pure Rust `std`**. Place optional crates behind Cargo features in `flow-rs/Cargo.toml` or separate binding crates (`flow-py/`).
2. **Oracle parity:** `flow/` (Python v0.5) is **frozen** as the differential reference oracle — do all compiler, VM, and tooling work in `flow-rs/` and `flow-py/`.
3. **Zero warnings & tests required:** Every PR should compile cleanly and pass the relevant test suites below.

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
```

*(VS Code extension: `cd flow-rs/editors/vscode && npm install && npm run compile`. PyO3 bindings: `cd flow-py && maturin build --release`.)*

## Good First Areas
- Trying to break Prover 2.0 (`flow-rs/src/contracts.rs`) or the sandbox (`flow-rs/src/capabilities.rs`) and filing minimal reproducers
- Adding pure-Rust `std/*` tests & examples
- Improving LSP diagnostics, Quick Fix patches, and VS Code UX

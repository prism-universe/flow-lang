## Summary
<!-- What does this PR change and why? -->

## Checklist
- [ ] Default `cargo build --release --manifest-path flow-rs/Cargo.toml` stays **zero external Cargo deps** (`0` warnings)
- [ ] `cargo test --manifest-path flow-rs/Cargo.toml` passes
- [ ] `cargo test --release --manifest-path flow-rs/Cargo.toml --features full` passes *(if touching `stdlib_ext.rs` or `capabilities.rs`)*
- [ ] `python flow-py/tests/test_flow_lang.py` passes *(if touching `vm.rs`, `interop.rs`, or `flow-py/`)*
- [ ] `python flow-rs/scripts/diff_oracle.py` passes *(if compiler/VM semantics changed)*
- [ ] Docs/spec updated if CLI, syntax, or `--json` schemas changed

## Summary
<!-- What does this PR change and why? -->

## Checklist
- [ ] Default `cargo build --release --manifest-path flow-rs/Cargo.toml` stays **zero-dependency** (`0` warnings)
- [ ] `cargo test --manifest-path flow-rs/Cargo.toml` passes
- [ ] `python flow-rs/scripts/diff_oracle.py` passes (if compiler/VM semantics changed)
- [ ] Docs/spec updated if CLI, syntax, or `--json` schemas changed

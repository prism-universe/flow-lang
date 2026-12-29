# Flow Distribution Guide

Everything needed to release, install, and distribute **Flow (`flow-rs`)** across Windows, Linux, and macOS as a **zero-dependency single binary**.

---

## 1. Automated Cross-Platform Releases

[`.github/workflows/release.yml`](../.github/workflows/release.yml) automatically builds and publishes binaries when you push a version tag:

```powershell
git tag v0.5.0
git push origin v0.5.0
```

Artifacts produced for each release:
- `flow-v0.5.0-x86_64-pc-windows-msvc.zip`
- `flow-v0.5.0-x86_64-unknown-linux-gnu.tar.gz`
- `flow-v0.5.0-aarch64-apple-darwin.tar.gz`
- `flow-v0.5.0-x86_64-apple-darwin.tar.gz`
- `SHA256SUMS.txt` (verified automatically by `install.ps1` and `install.sh`)

---

## 2. User Install Commands

### Local Install (Current Machine)
```powershell
.\flow-rs\scripts\install.ps1
flow --version
```

### Remote GitHub Release Install (Once Published)
- **Windows (PowerShell):**
  ```powershell
  $env:FLOW_REPO = "prism-universe/flow-lang"
  irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 | iex
  ```
- **Linux / macOS:**
  ```sh
  FLOW_REPO="prism-universe/flow-lang" curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh | sh
  ```

Both installers verify the archive's **SHA-256 checksum** against `SHA256SUMS.txt` before copying the binary onto `PATH`.

---

## 3. Package Manager Next Steps (Once v0.5.0 Release Is Live)

1. **Scoop (Windows):** Add a `flow.json` bucket pointing to `flow-v0.5.0-x86_64-pc-windows-msvc.zip` + its SHA-256 from `SHA256SUMS.txt`.
2. **Homebrew (macOS/Linux):** Add `Formula/flow.rb` pointing to the `.tar.gz` release URLs + SHA-256 hashes.
3. **VS Code Marketplace:** Package `flow-rs/editors/vscode/` with `vsce package` and wire an extension client calling `flow lsp`.
4. **PyPI (`pip install flow-lang`):** Add a thin PyO3 crate wrapping `flow-rs` so Python AI agents can call `flow.run(code, allow_read=[...])` in-process at Rust speed.

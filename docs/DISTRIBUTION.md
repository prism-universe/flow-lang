# Flow Distribution Guide

Everything needed to release, install, and distribute **Flow (`flow-rs`)** across Windows, Linux, and macOS in both **slim (zero-dependency)** and **full (`--features full`)** builds.

---

## 1. Automated Cross-Platform Dual Releases

[`.github/workflows/release.yml`](../.github/workflows/release.yml) automatically builds and publishes **both** variants when you push a version tag:

```powershell
git tag v0.6.0
git push origin v0.6.0
```

Artifacts produced for each release (both slim and full across all 4 targets + checksums):
- `flow-v0.6.0-<target>.{zip,tar.gz}` — zero-dependency core (`~1.6 MB`)
- `flow-full-v0.6.0-<target>.{zip,tar.gz}` — includes `std/http`, `std/regex`, `std/sqlite`, and `std/wasm` (`~9.5 MB`)
- Targets: `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`
- `SHA256SUMS.txt` (verified automatically by `install.ps1` and `install.sh`)

---

## 2. User Install Commands

### Local Install (Current Machine)
```powershell
.\flow-rs\scripts\install.ps1
flow --version
```

### Remote GitHub Release Install
- **Windows (PowerShell) — Slim:**
  ```powershell
  irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 | iex
  ```
- **Windows (PowerShell) — Full (`http`, `regex`, `sqlite`, `wasm`):**
  ```powershell
  $env:FLOW_VARIANT = "full"
  irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 | iex
  ```
- **Linux / macOS — Slim:**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh | sh
  ```
- **Linux / macOS — Full:**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh | sh -s -- --full
  ```

Both installers install the binary as `flow` / `flow.exe` onto `PATH` and verify the archive's **SHA-256 checksum** against `SHA256SUMS.txt` before copying it.

---

## 3. Upcoming Distribution Channels

1. **VS Code Extension (Phase 2 — Built):** Run `npm install && npm run compile && npx @vscode/vsce package` inside `flow-rs/editors/vscode/` to build the `.vsix` connected to `flow lsp` (hover proofs, go-to-definition, outline, Quick Fix, formatting).
2. **PyPI (`pip install flow-lang`, Phase 3 — Built):** Thin PyO3 crate in `flow-py/` wrapping `flow::*` (`0.63 MB` wheel on Python 3.14), with `.github/workflows/wheels.yml` building multi-platform wheels via `maturin-action`.
3. **Scoop / Homebrew / winget (Phase 5):** Manifests pointing directly to the release archives + `SHA256SUMS.txt`.

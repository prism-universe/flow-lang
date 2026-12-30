<div align="center">

# Flow (`flow-lang`)

**The zero-dependency Rust programming language built for safe AI-generated code.**

*Static interval contract proofs • Generic ADTs • Deny-by-default sandboxing • 1.51 MB single binary*

[![CI](https://github.com/prism-universe/flow-lang/actions/workflows/ci.yml/badge.svg)](https://github.com/prism-universe/flow-lang/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/prism-universe/flow-lang?label=release)](https://github.com/prism-universe/flow-lang/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Deps](https://img.shields.io/badge/rust%20deps-0%20(pure%20std)-brightgreen.svg)](flow-rs/Cargo.toml)

</div>

---

## Why Flow?

AI writes code fast. **Trusting it in production is the hard part.**

- **Python / JS** are easy for AI to write, but dangerous to run untrusted (full OS access, silent `null` crashes, no contracts).
- **Rust / Go / Java** are safe and fast, but heavy for AI to generate and slow for humans to review.

**Flow owns the closed loop:**

```mermaid
flowchart LR
    AI["AI / Human Writes\nMinimal Flow (.fl)"] --> Check["flow inspect --json\n(Types + Interval Proofs\n+ Capability Manifest)"]
    Check -->|Structured JSON Fix Patch| AI
    Check -->|Approved| Run["flow run\n(Deny-by-Default Sandbox\n+ --max-steps Fuel Limit)"]
```

---

## See It in 10 Seconds

```text
fn clamp(x: Int) -> Int
  ensure result >= 0 && result <= 100
{
  if x < 0 { 0 } else if x > 100 { 100 } else { x }
}

let valid = [120, -5, 42]
  |> map(clamp)
  |> print()
```

Run `flow inspect --json app.fl` **before executing a single line**:

```json
{
  "ok": true,
  "required_capabilities": [],
  "contract_proofs": [
    { "fn": "clamp", "kind": "ensure", "status": "proven" }
  ]
}
```

- **No semicolons, no `null`, no exceptions, no implicit coercions.**
- **`clamp`'s postcondition is mathematically proven at compile time** — zero Z3 or external solvers.
- **No hidden permissions:** if a script calls `read_file`, `flow inspect --json` reports `["fs.read"]`, and `flow run` **denies it by default** (returning `Err("Permission denied: ...")` cleanly through `Result`).

---

## Install in One Line

### Windows (PowerShell)
```powershell
# Default slim zero-dependency build (~1.6 MB)
irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 | iex

# Optional full build (adds std/http, std/regex, std/sqlite, std/wasm)
$env:FLOW_VARIANT = "full"
irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 | iex
flow --version
```

### Linux / macOS
```sh
# Default slim zero-dependency build
curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh | sh

# Optional full build (adds std/http, std/regex, std/sqlite, std/wasm)
curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh | sh -s -- --full
flow --version
```

*(Both installers verify the archive's **SHA-256 checksum** against `SHA256SUMS.txt` before installing.)*

---

## Quick Start

```sh
flow init my-app
cd my-app
flow run main.fl            # Auto-loads flow.toml sandbox & max_steps
flow test tests/basic.fl    # Built-in test blocks (< 1 ms)
flow fmt main.fl --write    # One canonical formatting style
flow verify --json main.fl  # Contracts, capabilities & flow.toml policy diff
flow fix --write main.fl    # Auto-apply machine-applicable error patches
flow inspect --json main.fl # Schema, contract proofs & capabilities
flow repl                   # Interactive prompt (=> value : Type)
```

---

## What Makes Flow Different

| Feature | Flow (`flow-rs`) |
| :--- | :--- |
| **Core dependencies** | **0** (100% pure Rust `std`, `1.54 MB` binary; optional `--features http,regex,sqlite,wasm,full`) |
| **Contracts (`require` / `ensure`)** | Header-level, interval-proven statically, enforced at runtime (even on `?` exits) |
| **Data modeling** | Immutable records (`type`), generic ADTs (`enum`), `Map<String, V>` (`std/map`), exhaustive `match` |
| **Stdlib (`std/*`)** | 17 zero-dep modules (incl. `base64`, `bytes`, `path`, `url`, `template`, `log`, `uuid`, `time`, `list`, `map`) + 4 opt-in feature modules (`http`, `regex`, `sqlite`, `wasm`) |
| **Error handling** | Zero exceptions — `Result<T, E>` + `?` everywhere (including sandbox denials) |
| **AI diagnostics** | Native `--json` errors with exact spans, hints, and `"replacement"` patches |
| **Sandboxing** | Deny-by-default (`--allow-read/write/net/env/ffi/db/wasm`), canonicalized paths, `--max-steps` fuel limit (`R007`) |
| **Packages (`flow add`)** | SHA-256 `flow.lock`, **zero `postinstall` scripts**, blocks silent capability escalation |
| **Polyglot interop** | `extern "cmd:python worker.py"` JSON stdin/stdout bridge with strict validation |
| **Tooling included** | `run`, `check`, `inspect`, `test`, `fmt`, `repl`, `dis`, `lsp`, `init`, `add` + VS Code grammar |

---

## Optional Cargo Feature Profiles

The default release build compiles with **zero external dependencies** (`1.54 MB`). Enable heavier modules opt-in:

```sh
cargo build --release --manifest-path flow-rs/Cargo.toml --features regex   # std/regex
cargo build --release --manifest-path flow-rs/Cargo.toml --features http    # std/http (TLS via ureq + rustls)
cargo build --release --manifest-path flow-rs/Cargo.toml --features sqlite  # std/sqlite (bundled SQLite3)
cargo build --release --manifest-path flow-rs/Cargo.toml --features wasm    # std/wasm (fuel-metered wasmi + string ABI)
cargo build --release --manifest-path flow-rs/Cargo.toml --features ai      # std/ai (OpenAI-compatible LLM calls via ureq)
cargo build --release --manifest-path flow-rs/Cargo.toml --features full    # All 5 modules
```

---

## Benchmark (`fib(22)` = `17711`)

| Engine | Time | Speedup |
| :--- | :--- | :--- |
| Python v0.5 Bytecode VM | `~410 ms` | `1.0x` |
| Rust `flow.exe` (incl. Windows process spawn) | **`~35 ms`** | **`~11.5x`** |

---

## Documentation
- **[SPEC v1.0.0](docs/SPEC_v1.0.md)** — Frozen grammar, type system, Prover 2.0, capabilities, `flow.toml`/`flow.lock`, and error codes.
- **[The Story of Flow](docs/FLOW_DOCUMENTARY.md)** — From first principles to a pure-Rust bytecode VM.
- **[Getting Started & Reference Guide](docs/GETTING_STARTED.md)** — CLI, `flow.toml`, syntax, `std/*` library, and error codes.
- **[Examples Cookbook](docs/EXAMPLES.md)** — 9 explained, runnable examples.
- **[Distribution Guide](docs/DISTRIBUTION.md)** — Cross-platform releases, Scoop/Homebrew/winget manifests, and capability-indexed registry.

## Repository Layout
- `flow-rs/` — Active **pure-Rust** compiler, flat-stack VM, CLI, LSP, VS Code grammar, installers, and `examples/ai_pipeline/`.
- `flow/` — Frozen **Python v0.5** reference oracle (`55/55` tests) for differential cross-verification.

## License
Licensed under the [Apache License 2.0](LICENSE) — Copyright 2026 Mayukh Mukherjee.

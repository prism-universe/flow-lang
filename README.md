# Flow Language (`flow-rs`)

**Flow** is a statically typed, semicolon-free, expression-oriented programming language built for **safe AI-generated code, fast human review, and deny-by-default sandboxing** — compiled to a **zero-dependency, pure-Rust native single binary (`flow.exe` / `flow`)**.

## Why Flow?
- **Canonical, Minimal Syntax:** No semicolons, no `null`, no exceptions, no implicit coercions, `|x| => ...` lambdas, multi-line `|>` pipelines, and `if`/`match` expressions.
- **Built-in Contracts + Static Interval Prover:** `require` / `ensure` sit in the function header. Flow's zero-dep interval prover mathematically proves postconditions like `abs_val` / `clamp` at compile time (`"status": "proven"` in `flow inspect --json`) and catches impossible calls statically (`C001`/`C002`).
- **Generic ADTs (`enum`) & Immutable `Map<String, V>`:** Exhaustive `match` checks with exact missing-variant diagnostics (`T014`) and `Result<T, E>` + `?` early return.
- **Deny-by-Default Sandbox + Fuel Limit:** Zero OS access unless granted via `flow.toml` or CLI flags (`--allow-read`, `--allow-write`, `--allow-net`, `--allow-env`, `--allow-ffi`), plus `--max-steps=<N>` (`R007`) to stop infinite loops.
- **Capability-Locked Packages (`flow add` + `flow.lock`):** Zero `postinstall` scripts, SHA-256 content-addressed hashing, and automatic blocks when a package update escalates permissions.
- **Polyglot Interop (`extern "cmd:..."`):** Call existing Python/Node/Go scripts over JSON stdin/stdout with strict contract checking and capability gating.

## Quick Start

```powershell
# Build zero-dependency native binary
cargo build --release --manifest-path flow-rs/Cargo.toml

# Install onto PATH (Windows PowerShell)
.\flow-rs\scripts\install.ps1

# Scaffold a new project with flow.toml, main.fl, and tests/basic.fl
flow init my-app
cd my-app

# Run, test, format, inspect, and launch REPL
flow run main.fl
flow test tests/basic.fl
flow fmt main.fl --write
flow inspect --json main.fl
flow repl
```

## Example

```text
import "std/map"

fn clamp(x: Int) -> Int
  ensure result >= 0 && result <= 100
{
  if x < 0 { 0 } else if x > 100 { 100 } else { x }
}

let scores: Map<String, Int> = map_new()
  |> map_set("ada", clamp(120))
  |> map_set("bob", clamp(-5))

print(map_get(scores, "ada"))
```

## Documentation
- **[The Story of Flow](docs/FLOW_DOCUMENTARY.md)** — Full documentary from toy compiler to pure-Rust VM.
- **[Getting Started & Reference Guide](docs/GETTING_STARTED.md)** — Installation, `flow.toml`, CLI commands, syntax, stdlib, and error codes.
- **[Examples Cookbook](docs/EXAMPLES.md)** — Explained examples from hello pipeline to ADTs, proven contracts, `std/map`, and polyglot interop.
- **[Distribution Guide](docs/DISTRIBUTION.md)** — Cross-platform GitHub Releases, SHA-256 verified installers, and package manager next steps.

## Repository Layout
- `flow-rs/` — Active **pure-Rust** compiler, flat-stack VM, CLI, LSP, VS Code extension, installers, and `examples/ai_pipeline/`.
- `flow/` — Frozen **Python v0.5** reference oracle (`55/55` tests) used for differential cross-verification.

## Benchmark (`fib(22)` = `17711`)
| Engine | Time | Speedup |
| :--- | :--- | :--- |
| Python v0.5 Bytecode VM | `~410 ms` | `1.0x` |
| Rust `flow.exe` (incl. Windows process spawn) | **`~35 ms`** | **`~11.5x`** |

## License
Licensed under the [Apache License 2.0](LICENSE) — Copyright 2026 Mayukh Mukherjee.

<div align="center">

<img src="docs/assets/flow-banner.svg" alt="Flow — Compile-time contracts, generic ADTs, deny-by-default sandbox, built-in LSP" width="100%" />

<p>
  <a href="https://github.com/prism-universe/flow-lang/actions/workflows/ci.yml"><img src="https://github.com/prism-universe/flow-lang/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/prism-universe/flow-lang/actions/workflows/wheels.yml"><img src="https://github.com/prism-universe/flow-lang/actions/workflows/wheels.yml/badge.svg" alt="Python Wheels" /></a>
  <a href="https://pypi.org/project/prism-flow-lang/"><img src="https://img.shields.io/pypi/v/prism-flow-lang?label=pypi" alt="PyPI" /></a>
  <a href="https://github.com/prism-universe/flow-lang/releases"><img src="https://img.shields.io/github/v/release/prism-universe/flow-lang?label=release" alt="Release" /></a>
  <a href="flow-rs/Cargo.toml"><img src="https://img.shields.io/badge/deps-0%20(pure%20std)-34d399.svg" alt="Zero Dependencies" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-38bdf8.svg" alt="Apache 2.0" /></a>
</p>

**A zero-dependency Rust scripting & orchestration language with compile-time contracts, generic ADTs, deny-by-default permissions, and a built-in LSP — in one `~2 MB` binary.**

**[Try the Browser Playground (`~592 KB` WASM, zero install)](https://prism-universe.github.io/flow-lang/)** · **[Read the Flow Handbook](https://prism-universe.github.io/flow-lang/handbook.html)**

</div>

---

## Proof in 10 Seconds (Zero Z3)

```text
fn clamp(v: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  if v < lo { lo } else if v > hi { hi } else { v }
}
```

Run `flow verify --json app.fl` **before executing a single line**:

```json
{
  "ok": true,
  "policy_ok": true,
  "required_capabilities": [],
  "contracts": {
    "proven": 1,
    "runtime": 1,
    "proofs": [
      { "fn": "clamp", "kind": "require", "status": "runtime" },
      { "fn": "clamp", "kind": "ensure", "status": "proven" }
    ]
  }
}
```

`ensure` is proven assuming `require` — and **proven `ensure` clauses are elided from compiled bytecode** (zero runtime overhead). Interprocedural return-range summaries let callers verify downstream `require` clauses statically too.
No semicolons. No `null`. No exceptions. No implicit `Int`/`Float` coercions.

---

## Install

Download a release archive directly from [GitHub Releases](https://github.com/prism-universe/flow-lang/releases) and verify against `SHA256SUMS.txt`, or use a one-line installer (which verifies SHA-256 automatically):

| Platform | Default Slim (`~2 MB`, 0 external deps) | Full (`http`, `regex`, `sqlite`, `wasm`, `ai`, `tls`, `crypto`) |
| :--- | :--- | :--- |
| **Windows** (PS) | `irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 \| iex` | `$env:FLOW_VARIANT="full"; irm https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.ps1 \| iex` |
| **Linux / macOS** | `curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh \| sh` | `curl -fsSL https://raw.githubusercontent.com/prism-universe/flow-lang/main/flow-rs/scripts/install.sh \| sh -s -- --full` |

*Package manager manifests (Scoop, Homebrew, winget) live in [`packaging/`](packaging/).*

---

## Architecture

```mermaid
flowchart LR
  Src["Flow (.fl)"] --> Check["Type Checker +\nContract Prover (RelEnv/IntRange)\n+ Capability Scanner"]
  Check -->|"--json + replacement patch"| Fix["flow fix --write /\nflow lsp Quick Fix"]
  Check --> VM["Flat-Stack Bytecode VM\n(Copy opcodes, fuel R007,\ndeny-by-default sandbox)"]
  VM --> Out["Result&lt;T, E&gt; /\nstdout / JSON"]
```

---

## One Binary, Full Toolchain

| Command | Purpose |
| :--- | :--- |
| `flow init [dir] [--template=cli\|pipeline\|worker\|api\|webhook\|edge-proxy] [--agent]` | Scaffold `flow.toml`, `main.fl`, `tests/basic.fl` (plus `AGENTS.md` with `--agent`) |
| `flow run [--strict-policy] [--fn=<name> --arg=<json>] main.fl\|.flb` | Run a script or `.flb` bundle inside the deny-by-default sandbox (auto-reads `flow.toml`, `--max-steps`, `--max-mem-mb`, `--timeout-ms`, `--record`/`--replay`; `--strict-policy` fails closed on undeclared capabilities) |
| `flow serve <file.fl> [--host=...] [--port=...] [--workers=N] [--rate-limit=RPS] [--body-timeout-ms=...] [--no-keep-alive] [--ws-fn=<name>] [--tls-cert=... --tls-key=...] [--record-failures=<dir>]` | Hardened zero-dep HTTP/1.1 + RFC 6455 WebSocket server (optional `--features tls` TLS 1.3): compact `READY` banner, fresh VM per request/msg, smuggling defenses, chunked decoding, Slowloris & TLS pre-handshake deadlines, keep-alive, `/healthz` + Prometheus `/metrics`, redacted `.req.json` sidecars, OS signal drain |
| `flow keygen [--out=<prefix>] [--json]` | Generate an Ed25519 signing keypair (`0600` private key on Unix, no-clobber; `--features crypto`, included in `full`) |
| `flow replay-http <req.json> <file.fl> [--body=<str\|@path>] [--replay=<trace.json>] [--json]` | Replay captured production `.req.json` sidecars deterministically offline under `deny_all()` (auto-discovers sibling `<id>.trace.json`, reads sibling `flow.toml` policy, verifies `body_sha256`) |
| `flow trace inspect <trace.json> [--json]` | Inspect recorded replay trace events with automatic secret redaction |
| `flow build [--out=<file.flb>] [--sign=<key_file>] main.fl` | Compile Proof-Carrying Bytecode (`FLB2`) with embedded Trust Receipt JSON, SHA-256 digest & optional Ed25519 `FSIG` trailer |
| `flow verify [--json] [--strict-policy] [--pubkey=<file_or_hex>] main.fl\|.flb` | Tamper-evident Trust Receipt (`source_sha256`, `missing_features` slim-vs-full hints, `proven`/`runtime` contracts with `-v` per-contract list, `function_effects`, fuel bound, `SIGNED`/`UNSIGNED`/`PRESENT (unverified)` badges & auto-verified `FSIG` Ed25519 signature) |
| `flow bind --pyi\|--dts\|--json-schema main.fl` | Generate Python `.pyi`, TypeScript `.d.ts`, or JSON Schema bindings for exported functions & records |
| `flow fix --write main.fl` | Apply machine-applicable error patches and re-check |
| `flow inspect --json main.fl` | Export types, enums, signatures, `std_modules`, proofs & capabilities |
| `flow test [file.fl\|dir] [--filter=<substr>] [--changed] [--fuzz] [--virtual-env] [--update-snapshots]` | Discover and run `test` blocks (SHA-256 + import caching, contract-driven fuzzing & shrinking, in-memory FS/env/HTTP mocks, golden snapshots) |
| `flow bench <file.fl> [--fn=<name>] [--arg=<json>] [--iters=<N>] [--json]` | Benchmark wall-clock ms and exact deterministic VM fuel instructions |
| `flow map [dir\|file.fl] [--json]` | Compact repo-wide symbol, contract, effect, and capability map |
| `flow deps <fn_name> [dir\|file.fl] [--json]` | Transitive reverse call-graph impact (affected callers & tests) |
| `flow gate [file.fl\|dir] [--strict-policy] [--json]` | Single CI/agent verification gate: `fmt --check` → `check` → `verify` → `test` |
| `flow fmt [--write\|--check] main.fl` | Canonical zero-config formatting (`--check` exits `3` on diff) |
| `flow watch <file.fl\|dir> [--run\|--test\|--verify\|--check]` | Zero-dep 250 ms polling loop for live feedback on save |
| `flow guide [--ai\|--compact\|--json]` | Compiler-generated Flow spec tailored to this exact binary (slim vs `full`) + real gotchas |
| `flow explain <CODE> [--json]` | Offline error explanation, cause, fix, and minimal reproducer |
| `flow doc [module\|builtin] [--json]` | Offline stdlib module and builtin signatures, caps, features, and examples |
| `flow doctor [dir] [--json]` | Diagnose install variant, features, `PATH` shadowing, `flow.toml`, `flow.lock`, `extern` executables, and scan top-level + `src/` `.fl` files for `missing_features` |
| `flow completions <powershell\|bash\|zsh\|fish>` | Generate shell tab-completion scripts from the CLI command registry |
| `flow repl` | Interactive prompt printing `=> value : Type` (multi-line `{`/`(`/`[` balance, `:help`, `:type`, `:load`, `:reset`, `:clear`, `:q`) |
| `flow add pkg.fl [--trust]` | SHA-256 `flow.lock`, zero `postinstall` scripts, blocks capability escalation |
| `flow lsp` | Built-in stdio JSON-RPC LSP (hover proofs, cross-file go-to-definition, outline, completion, signature help, token rename, semantic tokens, Quick Fix, format) |
| `flow update` (`--update`) | Self-update in place via the SHA-256-verified installer (`--full` / `--slim` / `--dry-run`, zero bloat in `flow.exe`) |

*All commands accept `--flag=val` and space-separated `--flag val` (e.g., `--port 8080`, `--out out.flb`), global `-q`/`--quiet` and `-v`/`--verbose`, and `--color=auto|always|never` (honors `NO_COLOR`).*

---

## Explore in 60 Seconds

<details>
<summary><b>Deny access cleanly (returns <code>Err</code>, never crashes)</b></summary>

```text
import "std/fs"

let content = match read_file("secret.txt") {
  Ok(text) => text
  Err(msg) => msg   // "Permission denied: fs.read is disabled for \"secret.txt\""
}
```
Capabilities (`fs.read`, `fs.write`, `net.http`, `env.read`, `ffi.call`, `db.sqlite`, `wasm.exec`) are denied until granted via CLI flag or `flow.toml`. Paths are canonicalized before prefix checks.
</details>

<details>
<summary><b>Embed in Python at Rust speed (<code>flow-py/</code> via PyO3)</b></summary>

```python
import flow_lang

code = """
extern fn score(s: String) -> Result<Int, String>
match score("hi") {
  Ok(v) => v
  Err(_) => 0
}
"""
res = flow_lang.run(
    code,
    host_fns={"score": lambda s: len(s) * 10},  # bool rejected for Int
    max_steps=100_000,
)
# {"ok": True, "value": 20, "required_ffi": ["host:score"], ...}
```
*Live on PyPI: `pip install prism-flow-lang` (Python import remains `import flow_lang`). Multi-platform wheels build in [GitHub Actions](https://github.com/prism-universe/flow-lang/actions/workflows/wheels.yml). See [`flow-py/examples/agent_loop.py`](flow-py/examples/agent_loop.py).*
</details>

<details>
<summary><b>Stdlib &amp; optional Cargo feature profiles</b></summary>

- **20 zero-dep modules (153 total builtins across 25 modules):** `fs` (`read_file`, `write_file`, `exists`, `list_dir`, `mkdir_all`, `remove_file`), `json` (`json_stringify`, list getters), `str`, `math` (`sin`, `cos`, `log`, `clamp_*`), `list`, `map`, `hash` (`sha256`, `sha512`, `hmac_sha256`, `verify_hmac_sha256`, `const_time_eq`), `time` (mock clock + ISO-8601), `base64`, `bytes`, `path`, `url` (`url_parse`, `url_join`, `url_query_params*`, `form_encode`, `parse_cookies`, `route_match`), `template`, `log` (auto-redacting secrets), `uuid` (OS entropy), `csv` (RFC 4180 + `csv_stringify`), `toml`, `yaml`, `test` (`assert_eq`/`assert_ok`/`assert_err`/`approx_eq`/`assert_snapshot`), `env` — plus pure `cosine_similarity` in `std/ai` and pure `resp_json`/`resp_text`/`resp_with_cors`/`resp_sse` in `std/http`.
- **7 opt-in features** (`cargo build --release --manifest-path flow-rs/Cargo.toml --features <name>`):
  `regex` (`std/regex`, incl. `regex_captures`), `http` (`std/http`, DNS-pinned `ureq`+`rustls`, `http_fetch_retry`, `http_batch`), `sqlite` (`std/sqlite`, bundled + parameterized `db_*_params`), `wasm` (`std/wasm`, fuel- & memory-limited `wasmi` w/ `i64`, `f64`, `f64_list`, `str`, `bytes` ABIs), `ai` (`std/ai` LLM calls), `tls` (native TLS 1.3 serving in `flow serve`), `crypto` (Ed25519 `.flb` signing & verification via `aws-lc-rs`), or `full` (all 7).
</details>

<details>
<summary><b>Benchmarks — Rust VM vs. Original Python v0.5 Oracle (Windows, measured on <code>main</code>)</b></summary>

| Workload | Python v0.5 Oracle | Rust `flow.exe` / `flow_lang` | Speedup |
| :--- | ---: | ---: | ---: |
| `fib(22)` CLI (incl. process spawn) | `918.13 ms` | **`29.34 ms`** | **`31.3x`** |
| `fib(25)` in-proc (`flow_lang`) | — | **`75.73 ms`** (min `47.37 ms`) | — |
| `range(10000) \|> filter \|> map \|> reduce` | — | **`7.84 ms`** (min `6.75 ms`) | — |
| Cold-start CLI (20 runs, median) | — | **`20.50 ms`** (slim) | vs CPython `62.90 ms`, Node `86.60 ms` |
| `sum_n(500)` runtime contract overhead | — | **`0.496 ms`** (`1.46x` vs `0.340 ms` bare) | — |
</details>

---

## Repo Tour (Start Here If Reading Code)

| Path | What's Inside |
| :--- | :--- |
| [`flow-rs/src/contracts.rs`](flow-rs/src/contracts.rs) | Static contract prover: `IntRange` intervals, `RelEnv` ordering graph, branch-sensitive & interprocedural `ensure` summaries |
| [`flow-rs/src/vm.rs`](flow-rs/src/vm.rs) | Flat-stack bytecode VM, compact `Value` (`<= 48 B`), `Copy` opcodes, HOF fast paths, fuel (`R007`), memory (`R008`), deadline (`R009`), `wasm_fuel`, `wasm_max_mem_bytes` (`64 MiB` `ResourceLimiter` cap), `host_fns` |
| [`flow-rs/src/capabilities.rs`](flow-rs/src/capabilities.rs) | Deny-by-default policy, path canonicalization, static capability scanner |
| [`flow-rs/src/lsp.rs`](flow-rs/src/lsp.rs) | Zero-dep JSON-RPC LSP (cross-file definition, completion, signature help, rename, semantic tokens, Quick Fix) |
| [`flow-rs/src/stdlib_pure.rs`](flow-rs/src/stdlib_pure.rs) | Base64, bytes, path, URL (`url_query_params_all`, `form_encode`, `parse_cookies`, `route_match`), pure `std/http` (`resp_json`, `resp_text`, `resp_with_cors`, `resp_sse`), template, secret-redacting JSON log, Hinnant ISO-8601, OS-entropy UUID, RFC 4180 CSV, SHA-512, `hmac_sha256`, `verify_hmac_sha256`, `const_time_eq`, TOML, YAML |
| [`flow-rs/src/stdlib_ext.rs`](flow-rs/src/stdlib_ext.rs) | Feature-gated `regex` (incl. `regex_captures`), `http` (DNS-pinned `PinnedResolver`, `http_fetch_retry`, `http_batch`), `sqlite` (incl. parameterized), `wasm` (`i64`, `f64`, `f64_list`, `str`, `bytes` ABIs + `StoreLimitsBuilder`), `ai`, plus `missing_features_for_builtins` & `format_feature_install_hint` |
| [`flow-py/`](flow-py/) | PyO3 Python bindings (`prism-flow-lang` / `import flow_lang`) with strict `bool`-vs-`int` boundary checks |
| [`flow-wasm/`](flow-wasm/) + [`playground/`](playground/) | Zero-dep `~592 KB` WebAssembly build + static browser playground |
| [`flow-rs/editors/vscode/`](flow-rs/editors/vscode/) | VS Code extension (`prism-flow-lang` / *Flow Language (Prism)*) wired to `flow lsp` |
| [`flow-rs/scripts/diff_oracle.py`](flow-rs/scripts/diff_oracle.py) | Differential parity harness vs frozen Python v0.5 oracle (`11/11` matched) |
| [`flow-rs/src/effects.rs`](flow-rs/src/effects.rs) | Fixed-point transitive effect inference (`effects` / `pure`) across call graphs, mutual recursion & HOFs |
| [`flow-rs/src/trace.rs`](flow-rs/src/trace.rs) | Deterministic `--record` / `--replay` side-effect tracing (`args_sha256`, `R010`) |
| [`flow-rs/src/server.rs`](flow-rs/src/server.rs) + [`ws.rs`](flow-rs/src/ws.rs) | Hardened zero-dep HTTP/1.1 + RFC 6455 WebSocket server (`flow serve`), optional TLS 1.3 (`--features tls`), rate limiter, `/metrics`, `replay-http` |
| [`flow-rs/src/flb.rs`](flow-rs/src/flb.rs) | Proof-Carrying Bytecode (`.flb` / `FLB2`) serializer, SHA-256 digest, ABI diagnostics, optional Ed25519 `FSIG` trailer (`--features crypto`) |
| [`flow-rs/src/bind.rs`](flow-rs/src/bind.rs) | Typed host binding generator (`--pyi`, `--dts`, `--json-schema`) |
| [`flow-rs/src/interop.rs`](flow-rs/src/interop.rs) | Hardened `extern` adapters (`cmd:`, `cmd-raw:`, pooled NDJSON `cmd-worker:`), `env_clear()`, threaded stdin, strict JSON |
| [`flow-rs/src/cli/`](flow-rs/src/cli/) | Modular CLI (`help.rs` registry incl. `Networking & Security` group, `args.rs` space-separated flags + global `-q`/`-v` + Levenshtein hints, `output.rs` ANSI helpers, `docs_cmd.rs` incl. `doctor` feature scan, `workflow_cmd.rs`, exit codes `0`–`5`) |
| [`flow-rs/src/fuzzer.rs`](flow-rs/src/fuzzer.rs) | Contract-driven fuzzer (`SplitMix64`), automatic shrinking & verified counterexample witnesses |
| [`flow-rs/tests/`](flow-rs/tests/) | 24 default + 3 live feature-gated integration suites (`127` default / `132` incl. live `http`+`crypto`+`wasm`, `0` warnings): audit regressions, CLI robustness, `superpowers_tests`, phase 3/4 ergonomics & superpowers, `tier1_networking_tests`, `phase_n2_networking_tests`, `phase_n3_networking_tests`, `ws_and_provenance_tests`, `http_client_live_tests`, `crypto_flb_tests`, `wasm_abi_live_tests`, VM perf & contract elision, TCO & Trust Receipts, security hardening, stdlib gaps, LSP, interop, resource envelope/replay, effects/aliased modules, `.flb` bytecode, `docs_sync` |
| [`registry/index.json`](registry/index.json) | Static registry prototype (1 sample package, `postinstall: false`) |

---

## Docs & Governance

[SPEC v1.0](docs/SPEC_v1.0.md) · [Getting Started](docs/GETTING_STARTED.md) · [Examples](docs/EXAMPLES.md) · [Story of Flow](docs/FLOW_DOCUMENTARY.md) · [Distribution](docs/DISTRIBUTION.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [License (Apache-2.0)](LICENSE)

*Layout: `flow-rs/` (`v1.5.0`, `127` default / `132` incl. live `http`+`crypto`+`wasm` suites, `0` warnings) · `flow-py/` (PyO3 bindings) · `flow/` (frozen Python v0.5 oracle, `55/55` tests).*

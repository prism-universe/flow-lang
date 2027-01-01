# Security Policy

## Scope of Flow's Sandbox
Flow's capability sandbox (`fs.read`, `fs.write`, `net.http`, `env.read`, `ffi.call`, `db.sqlite`, `wasm.exec`, and `--max-steps`) is an **application-level policy sandbox** inside the Flow VM — **not** an OS kernel container or VM hypervisor.

- Paths are canonicalized before prefix checks to block `../` traversal.
- Execution steps are bounded via `--max-steps=<N>` (`R007`), memory allocations via `--max-mem-mb=<N>` (`R008`), wall-clock time via `--timeout-ms=<N>` (`R009`), and call/re-entry depth via `R005` (`max_call_depth = 1000`, `max_reentry_depth = 24`). Self tail calls run in O(1) stack frames while still burning fuel (`R007`).
- VM integer arithmetic uses `checked_*` (and `checked_abs()` on `abs_int(i64::MIN)`), returning `R001` cleanly on overflow instead of panicking or silently wrapping.
- `std/http` and `std/ai` enforce `FLOW_HTTP_TIMEOUT_MS` (default `15,000 ms`), a `4 MB` response-body cap, per-hop redirect allowlist checks (max 5), and wildcard SSRF blocking for loopback, RFC1918, CGNAT, link-local/metadata, and ULA targets.
- `std/sqlite` disables `ATTACH DATABASE` (`SQLITE_LIMIT_ATTACHED = 0`, fail-closed) and offers parameterized queries (`db_exec_params`, `db_query_params`).
- `flow verify` emits tamper-evident `source_sha256` Trust Receipts flagging `UNBOUNDED` fuel, transitive `function_effects`, and any `extern "cmd:"` VM escapes; `--strict-policy` fails closed (exit code `4`) before execution on undeclared capabilities.
- Proof-Carrying Bytecode (`.flb` / `FLB1`) enforces exact compiler version, SHA-256 payload digest, and strict `verify_bytecode()` before execution (exit code `4` on tampering).
- Deterministic `--replay` traces hash request args with `args_sha256` (no plaintext args on disk), cap at `100,000` events / `4 MB` per entry, and fail closed with exit code `5` (`R010`) on drift.
- `extern "cmd:..."`, `cmd-raw:`, and pooled NDJSON `cmd-worker:` run after `env_clear()` (forwarding only minimal OS essentials plus keys explicitly granted via `--allow-env`), enforce `cmd_timeout_ms` / `FLOW_CMD_TIMEOUT_MS` (default `5,000 ms`) and a `4 MB` stdout cap, and reject non-finite floats (`NaN`/`Infinity`) and closures (`T019`), though granted host commands still run outside the VM sandbox.
- `flow add` never runs `postinstall` scripts and blocks silent capability escalation unless `--trust` is passed.
- **`extern "cmd:..."` warning:** Granting `--allow-ffi="cmd:*"` spawns arbitrary OS subprocesses **outside** Flow's VM sandbox; those child processes inherit host OS privileges.
- When running untrusted code with elevated privileges (`--allow-ffi`, `--allow-write`, `--allow-wasm`), pair Flow with OS-level isolation (containers, Job Objects, seccomp, or namespaces).

## Reporting a Vulnerability
Please **do not** open a public issue for:
- Sandbox or path-traversal bypasses
- Prover soundness bugs (false `"proven"` verdicts on invalid contracts)
- FFI boundary bypasses (e.g., `flow-py` type validation escapes)
- Denial-of-service crashes or panics in `flow-rs`

Report privately via **GitHub Security Advisories** (`Security` tab → *Report a vulnerability*) on `prism-universe/flow-lang`. Include a minimal `.fl` reproducer, CLI flags, and `flow --version` output. Best-effort initial response within **7 days**.

## Supported Versions
| Version | Supported |
| :--- | :--- |
| `1.4.x` | Yes |
| `1.3.x` | Security fixes only (upgrade to `1.4.x`) |
| `< 1.3` | No (upgrade to `1.4.x`) |

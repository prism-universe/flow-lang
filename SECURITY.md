# Security Policy

## Scope of Flow's Sandbox
Flow's capability sandbox (`fs.read`, `fs.write`, `net.http`, `env.read`, `ffi.call`, `db.sqlite`, `wasm.exec`, and `--max-steps`) is an **application-level policy sandbox** inside the Flow VM — **not** an OS kernel container or VM hypervisor.

- Paths are canonicalized before prefix checks to block `../` traversal.
- Execution steps are bounded via `--max-steps=<N>` (`R007`), memory allocations via `--max-mem-mb=<N>` (`R008`), wall-clock time via `--timeout-ms=<N>` (`R009`), and call/re-entry depth via `R005` (`max_call_depth = 1000`, `max_reentry_depth = 24`). Self tail calls run in O(1) stack frames while still burning fuel (`R007`).
- VM integer arithmetic uses `checked_*` (and `checked_abs()` on `abs_int(i64::MIN)`), returning `R001` cleanly on overflow instead of panicking or silently wrapping.
- `std/http` and `std/ai` enforce `FLOW_HTTP_TIMEOUT_MS` (default `15,000 ms`, clamped `100..=120,000 ms`), a `4 MB` response-body cap, `http`/`https`-only schemes, strict numeric ports, true DNS-pinned SSRF resolution (`PinnedResolver` via `ureq::Agent::with_parts`, blocking loopback, `0.0.0.0/8`, RFC1918, CGNAT, link-local/metadata, `198.18.0.0/15`, multicast, reserved `240.0.0.0/4`, and ULA under wildcard allowlists), per-hop redirect checks (max 5), `https→http` downgrade refusal, and cross-origin stripping of `Authorization`, `Proxy-Authorization`, and `Cookie`.
- `flow serve` validates handler/WebSocket entrypoints at startup, isolates a fresh `FlowVM` per request over startup-verified `FLB2` payloads, enforces strict RFC 9110 request validation and smuggling defenses (duplicate `CL`/`Host`, `TE`+`CL`, control chars, `%00`), wall-clock header/body Slowloris deadlines, bounded chunked decoding, bounded worker pools (`503`), per-IP rate limiting (`429`), `HEAD`/`204`/`304` body suppression, `X-Request-Id` echo/generation, CRLF header stripping, default `X-Content-Type-Options: nosniff`, and optional native TLS 1.3 (`--features tls`).
- `std/log`, `flow trace inspect`, and `flow serve` `.req.json` failure sidecars automatically redact secret keys (`Authorization`, `Cookie`, `X-Api-Key`, `api_key`, `private_key`, `access_key`, `token`, `secret`, `password`, `credential`, `jwt`, `session*`).
- `std/hash` provides constant-time `const_time_eq` and `verify_hmac_sha256` for webhook signature verification.
- `std/sqlite` disables `ATTACH DATABASE` (`SQLITE_LIMIT_ATTACHED = 0`, fail-closed) and offers parameterized queries (`db_exec_params`, `db_query_params`).
- `flow verify` emits tamper-evident `source_sha256` Trust Receipts flagging `UNBOUNDED` fuel, transitive `function_effects`, `trust_overrides`, and any `extern "cmd:"` VM escapes; `--strict-policy` fails closed (exit code `4`) before execution on undeclared capabilities.
- Proof-Carrying Bytecode (`.flb` / `FLB2`) enforces exact compiler version, SHA-256 payload digest, explicit ABI version diagnostics, and strict `verify_bytecode()` before execution (exit code `4` on tampering).
- Optional Ed25519 signing (`--features crypto`, included in `full`) appends a 101-byte `FSIG` trailer covering the entire `FLB2` core; `flow build --sign` refuses double-signing, `flow keygen` writes private keys with `create_new(true)` and Unix `0600` permissions, `flow verify` auto-verifies any present `FSIG` trailer and enforces `--strict-policy` (on slim builds without `--features crypto`, it warns `PRESENT (unverified — rebuild with --features crypto)`), and `flow run --pubkey=` enforces verified author provenance (exit code `4` on failure).
- `std/wasm` enforces configurable fuel (`wasm_fuel`) **and** `wasmi::StoreLimitsBuilder` linear-memory/table/instance caps (`wasm_max_mem_bytes`, default `64 MiB`) across all 5 `wasm_call_*` functions.
- `flow serve` WebSocket upgrades (`--ws-fn=`) enforce strict RFC 4648 base64 key padding bits, client masking, fragmented message size caps, RFC 6455 close codes (`1002`/`1007`/`1008`/`1009`), dedicated `active_ws` caps, per-message rate limits, TLS pre-handshake timeouts, and `T025` auto-tainting on `WsMsg`.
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
| `1.5.0` | Yes |
| `1.4.x` | Security fixes only (upgrade to `1.5.0`) |
| `< 1.4` | No (upgrade to `1.5.0`) |

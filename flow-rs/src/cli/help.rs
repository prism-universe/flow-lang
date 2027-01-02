//! Single source of truth for all CLI commands, flags, descriptions, and help text.

#[derive(Clone, Copy)]
pub struct CommandSpec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub summary: &'static str,
    pub usage: &'static str,
    pub requires_target: bool,
    pub allowed_flags: &'static [&'static str],
    pub notes: &'static str,
}

pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "run",
        aliases: &[],
        summary: "Execute a Flow script or Proof-Carrying Bytecode (.flb) in the sandbox",
        usage: "flow run <file.fl|file.flb> [flags]",
        requires_target: true,
        allowed_flags: &[
            "--json", "--strict-policy", "--color=", "--pubkey=",
            "--allow-all", "--no-fs",
            "--allow-read=", "--allow-write=", "--allow-net=", "--allow-env=",
            "--allow-ffi=", "--allow-db=", "--allow-wasm=",
            "--max-steps=", "--max-mem-mb=", "--timeout-ms=",
            "--record=", "--replay=", "--fn=", "--arg=",
        ],
        notes: "Loads sibling flow.toml automatically unless capability flags are passed on the CLI. Use --fn=<name> --arg=<json> to invoke a typed entry function directly.",
    },
    CommandSpec {
        name: "build",
        aliases: &[],
        summary: "Compile verified Proof-Carrying Bytecode (.flb / FLB2) with optional Ed25519 signature",
        usage: "flow build <file.fl> [--out=<file.flb>] [--sign=<key_file>] [sandbox-flags] [--json]",
        requires_target: true,
        allowed_flags: &[
            "--json", "--out=", "--sign=", "--color=",
            "--allow-all", "--no-fs",
            "--allow-read=", "--allow-write=", "--allow-net=", "--allow-env=",
            "--allow-ffi=", "--allow-db=", "--allow-wasm=", "--max-steps=",
        ],
        notes: "Bundles compiled bytecode (with proven ensure clauses elided), embedded Trust Receipt JSON, SHA-256 payload digest, and optional Ed25519 FSIG trailer (--features crypto).",
    },
    CommandSpec {
        name: "check",
        aliases: &[],
        summary: "Lex, parse, type-check, and check static contracts without executing",
        usage: "flow check <file.fl> [--json]",
        requires_target: true,
        allowed_flags: &["--json", "--color="],
        notes: "Returns exit code 3 on static errors (lex/parse/import/type/static C001-C002).",
    },
    CommandSpec {
        name: "verify",
        aliases: &[],
        summary: "Emit a tamper-evident Trust Receipt (.fl or .flb), check policy, and verify Ed25519 signatures",
        usage: "flow verify <file.fl|file.flb> [--strict-policy] [--pubkey=<file_or_hex>] [--json] [sandbox-flags]",
        requires_target: true,
        allowed_flags: &[
            "--json", "--strict-policy", "--pubkey=", "--color=",
            "--allow-all", "--no-fs",
            "--allow-read=", "--allow-write=", "--allow-net=", "--allow-env=",
            "--allow-ffi=", "--allow-db=", "--allow-wasm=", "--max-steps=",
        ],
        notes: "Exits with code 4 if --strict-policy fails or .flb integrity / Ed25519 signature verification fails.",
    },
    CommandSpec {
        name: "keygen",
        aliases: &[],
        summary: "Generate an Ed25519 signing keypair for `flow build --sign` (--features crypto)",
        usage: "flow keygen [--out=<prefix>] [--json]",
        requires_target: false,
        allowed_flags: &["--out=", "--json", "--color="],
        notes: "Writes <prefix>.ed25519.key (PKCS#8 hex) and <prefix>.ed25519.pub (32-byte raw hex).",
    },
    CommandSpec {
        name: "fix",
        aliases: &[],
        summary: "Iteratively apply machine-applicable error replacement patches",
        usage: "flow fix <file.fl> [--write] [--json]",
        requires_target: true,
        allowed_flags: &["--write", "--json", "--color="],
        notes: "Without --write, prints the patched source to stdout without modifying the file.",
    },
    CommandSpec {
        name: "inspect",
        aliases: &[],
        summary: "Export JSON schema: types, enums, functions, effects, proofs, and caps",
        usage: "flow inspect <file.fl> [--json]",
        requires_target: true,
        allowed_flags: &["--json", "--color="],
        notes: "Always outputs structured JSON including transitive function_effects and pure flags.",
    },
    CommandSpec {
        name: "bind",
        aliases: &[],
        summary: "Generate typed bindings (--pyi, --dts, --json-schema) or import (--from-py, --from-dts)",
        usage: "flow bind <file.fl> [--pyi|--dts|--json-schema] | flow bind --from-py=<file.py> | --from-dts=<file.d.ts>",
        requires_target: false,
        allowed_flags: &["--pyi", "--dts", "--json-schema", "--from-py=", "--from-dts=", "--color="],
        notes: "Defaults to --json-schema for .fl input. Use --from-py or --from-dts to generate extern fn stubs for existing Python/TS code.",
    },
    CommandSpec {
        name: "dis",
        aliases: &[],
        summary: "Disassemble compiled bytecode and nested closures",
        usage: "flow dis <file.fl>",
        requires_target: true,
        allowed_flags: &["--color="],
        notes: "Shows exact compiled instructions with statically proven ensure clauses elided.",
    },
    CommandSpec {
        name: "fmt",
        aliases: &[],
        summary: "Format Flow source to canonical style (or verify with --check)",
        usage: "flow fmt <file.fl> [--write|--check]",
        requires_target: true,
        allowed_flags: &["--write", "--check", "--json", "--color="],
        notes: "Use --check in CI to exit with code 3 when a file is not canonically formatted.",
    },
    CommandSpec {
        name: "init",
        aliases: &[],
        summary: "Scaffold a new Flow project (flow.toml, main.fl, tests/, optional AGENTS.md)",
        usage: "flow init [dir] [--template=cli|pipeline|worker|api|webhook|edge-proxy] [--agent]",
        requires_target: false,
        allowed_flags: &["--template=", "--agent", "--json", "--color="],
        notes: "With --agent, writes AGENTS.md containing live compiler rules for AI coding agents.",
    },
    CommandSpec {
        name: "test",
        aliases: &[],
        summary: "Run tests across a file/dir (with fuzzing, virtual-env, and snapshots)",
        usage: "flow test [file.fl|dir] [--filter=<substr>] [--changed] [--fuzz] [--virtual-env] [--update-snapshots] [--json]",
        requires_target: false,
        allowed_flags: &[
            "--filter=", "--changed", "--fuzz", "--fuzz-iters=", "--seed=",
            "--virtual-env", "--update-snapshots", "--json", "--color=",
            "--allow-all", "--no-fs",
            "--allow-read=", "--allow-write=", "--allow-net=", "--allow-env=",
            "--allow-ffi=", "--allow-db=", "--allow-wasm=",
            "--max-steps=", "--max-mem-mb=", "--timeout-ms=",
        ],
        notes: "Defaults to ./tests (or .). --fuzz generates contract-guided inputs & shrinks failing cases. --virtual-env isolates FS/env/HTTP in memory.",
    },
    CommandSpec {
        name: "bench",
        aliases: &[],
        summary: "Benchmark script or function reporting wall-clock ms and exact VM fuel",
        usage: "flow bench <file.fl> [--fn=<name>] [--arg=<json>] [--iters=<N>] [--json]",
        requires_target: true,
        allowed_flags: &[
            "--fn=", "--arg=", "--iters=", "--json", "--color=",
            "--allow-all", "--no-fs",
            "--allow-read=", "--allow-write=", "--allow-net=", "--allow-env=",
            "--allow-ffi=", "--allow-db=", "--allow-wasm=",
            "--max-steps=",
        ],
        notes: "VM fuel instructions are 100% deterministic across CPU loads for reliable CI regression checks.",
    },
    CommandSpec {
        name: "map",
        aliases: &[],
        summary: "Dump compact repo-wide symbol, contract, effect, and capability map",
        usage: "flow map [dir|file.fl] [--json]",
        requires_target: false,
        allowed_flags: &["--json", "--color="],
        notes: "Built for humans and AI agents to scan an entire project without reading every line.",
    },
    CommandSpec {
        name: "deps",
        aliases: &[],
        summary: "Trace reverse call-graph impact (affected callers & tests) for a function",
        usage: "flow deps <fn_name> [dir|file.fl] [--json]",
        requires_target: true,
        allowed_flags: &["--json", "--color="],
        notes: "Walks the transitive call graph backward to show every function and test impacted by a change.",
    },
    CommandSpec {
        name: "trace",
        aliases: &[],
        summary: "Inspect a recorded deterministic replay trace (.trace.json)",
        usage: "flow trace inspect <trace.json> [--json]",
        requires_target: true,
        allowed_flags: &["--json", "--color="],
        notes: "Prints a compact timeline of recorded effects with secret env keys redacted.",
    },
    CommandSpec {
        name: "serve",
        aliases: &[],
        summary: "Run a hardened, sandboxed HTTP/1.1 handler (fn handle(req: HttpReq) -> HttpResp)",
        usage: "flow serve <file.fl> [--host=127.0.0.1] [--port=8080] [--max-conns=32] [--workers=N] [--rate-limit=RPS] [--record-failures=<dir>] [sandbox-flags]",
        requires_target: true,
        allowed_flags: &[
            "--host=", "--port=", "--max-conns=", "--workers=", "--max-body-bytes=",
            "--header-timeout-ms=", "--body-timeout-ms=", "--rate-limit=", "--no-keep-alive",
            "--tls-cert=", "--tls-key=", "--ws-fn=",
            "--record-failures=", "--fn=", "--json", "--color=",
            "--allow-all", "--no-fs",
            "--allow-read=", "--allow-write=", "--allow-net=", "--allow-env=",
            "--allow-ffi=", "--allow-db=", "--allow-wasm=",
            "--max-steps=", "--max-mem-mb=", "--timeout-ms=",
        ],
        notes: "Zero-dep HTTP/1.1 server behind TLS proxy. Bounded worker pool, chunked decoding, keep-alive, rate limiting, /healthz + /metrics, fresh VM per request, and redacted failure sidecars.",
    },
    CommandSpec {
        name: "replay-http",
        aliases: &[],
        summary: "Deterministically replay a captured .req.json sidecar against an HTTP handler",
        usage: "flow replay-http <req.json> <file.fl> [--body=<str|@path>] [--replay=<trace.json>] [--fn=<name>] [--json]",
        requires_target: true,
        allowed_flags: &["--body=", "--replay=", "--fn=", "--max-steps=", "--json", "--color="],
        notes: "Runs inside deny-by-default sandbox (or with --replay=<trace.json> side effects) and checks body SHA-256 when --body= is supplied.",
    },
    CommandSpec {
        name: "gate",
        aliases: &[],
        summary: "Run CI/agent gate: fmt --check (advisory) -> check -> verify -> test",
        usage: "flow gate [file.fl|dir] [--strict-policy] [--strict-fmt] [--json] [sandbox-flags]",
        requires_target: false,
        allowed_flags: &[
            "--strict-policy", "--strict-fmt", "--json", "--filter=", "--changed", "--color=",
            "--allow-all", "--no-fs",
            "--allow-read=", "--allow-write=", "--allow-net=", "--allow-env=",
            "--allow-ffi=", "--allow-db=", "--allow-wasm=",
            "--max-steps=", "--max-mem-mb=", "--timeout-ms=",
        ],
        notes: "Formatting diffs are advisory unless --strict-fmt is passed. Compile, policy, and test errors always fail.",
    },
    CommandSpec {
        name: "watch",
        aliases: &[],
        summary: "Poll a file or directory and re-check, run, test, or verify on save",
        usage: "flow watch <file.fl|dir> [--run|--test|--verify|--check] [sandbox-flags]",
        requires_target: true,
        allowed_flags: &[
            "--run", "--test", "--verify", "--check", "--strict-policy", "--color=",
            "--allow-all", "--no-fs",
            "--allow-read=", "--allow-write=", "--allow-net=", "--allow-env=",
            "--allow-ffi=", "--allow-db=", "--allow-wasm=",
            "--max-steps=", "--max-mem-mb=", "--timeout-ms=",
        ],
        notes: "Zero-dependency mtime polling loop (250 ms interval). Defaults to --check.",
    },
    CommandSpec {
        name: "guide",
        aliases: &[],
        summary: "Emit a compiler-generated Flow spec tailored to this exact binary",
        usage: "flow guide [--ai|--compact|--json]",
        requires_target: false,
        allowed_flags: &["--ai", "--compact", "--json", "--color="],
        notes: "Lists only modules/features compiled into this binary (slim vs full) plus real gotchas.",
    },
    CommandSpec {
        name: "explain",
        aliases: &[],
        summary: "Explain a diagnostic error code offline with cause, fix, and example",
        usage: "flow explain <CODE> [--json]",
        requires_target: true,
        allowed_flags: &["--json", "--color="],
        notes: "Example: flow explain C001 or flow explain R007.",
    },
    CommandSpec {
        name: "doc",
        aliases: &[],
        summary: "Browse offline stdlib module and builtin signatures, caps, and examples",
        usage: "flow doc [module|builtin] [--json]",
        requires_target: false,
        allowed_flags: &["--json", "--color="],
        notes: "With no argument, lists all modules and their availability in this binary.",
    },
    CommandSpec {
        name: "doctor",
        aliases: &[],
        summary: "Diagnose Flow installation, features, PATH, flow.toml, and extern tools",
        usage: "flow doctor [dir] [--json]",
        requires_target: false,
        allowed_flags: &["--json", "--color="],
        notes: "Checks flow.toml syntax, flow.lock presence, PATH shadowing, and referenced cmd: executables.",
    },
    CommandSpec {
        name: "completions",
        aliases: &[],
        summary: "Print shell tab-completion script (powershell, bash, zsh, or fish)",
        usage: "flow completions <powershell|bash|zsh|fish>",
        requires_target: true,
        allowed_flags: &[],
        notes: "Generated directly from the CLI command registry so completions never drift.",
    },
    CommandSpec {
        name: "repl",
        aliases: &[],
        summary: "Start an interactive REPL printing '=> value : Type'",
        usage: "flow repl",
        requires_target: false,
        allowed_flags: &["--color="],
        notes: "Runs inside CapabilityPolicy::deny_all(). Type 'exit' to quit.",
    },
    CommandSpec {
        name: "lsp",
        aliases: &[],
        summary: "Start stdio JSON-RPC Language Server",
        usage: "flow lsp [--stdio]",
        requires_target: false,
        allowed_flags: &["--stdio"],
        notes: "Accepts --stdio as a compatibility flag for editor clients like VS Code.",
    },
    CommandSpec {
        name: "add",
        aliases: &[],
        summary: "Inspect, hash, and lock a local package file into flow.lock",
        usage: "flow add <pkg.fl> [--trust] [--json]",
        requires_target: true,
        allowed_flags: &["--trust", "--json", "--color="],
        notes: "Blocks capability escalation unless --trust is passed explicitly. Zero postinstall scripts.",
    },
    CommandSpec {
        name: "update",
        aliases: &["--update"],
        summary: "Self-update via the SHA-256-verified official installer",
        usage: "flow update [--slim|--full] [--dry-run]",
        requires_target: false,
        allowed_flags: &["--slim", "--full", "--dry-run"],
        notes: "Preserves your current slim vs full variant unless overridden.",
    },
    CommandSpec {
        name: "version",
        aliases: &["--version", "-V"],
        summary: "Print Flow version and enabled Cargo features",
        usage: "flow --version",
        requires_target: false,
        allowed_flags: &[],
        notes: "",
    },
];

pub fn find_command(raw: &str) -> Option<&'static CommandSpec> {
    COMMANDS
        .iter()
        .find(|c| c.name == raw || c.aliases.contains(&raw))
}

pub fn all_command_names() -> Vec<&'static str> {
    COMMANDS.iter().map(|c| c.name).collect()
}

pub fn all_known_flags(spec: &CommandSpec) -> Vec<&'static str> {
    let mut flags = spec.allowed_flags.to_vec();
    flags.push("--quiet");
    flags.push("-q");
    flags.push("--verbose");
    flags.push("-v");
    flags.push("--help");
    flags.push("-h");
    flags
}

pub fn format_top_help(version_line: &str) -> String {
    format_top_help_colored(version_line, false)
}

pub fn format_top_help_colored(version_line: &str, color: bool) -> String {
    use super::output::{bold, cyan, dim};
    let mut out = String::new();
    out.push_str(&format!(
        "{} — statically typed, contract-verified, sandboxed ADT language\n\n",
        bold(version_line, color)
    ));
    out.push_str(&format!("{} flow <command> [target] [flags]\n\n", bold("Usage:", color)));
    let groups: &[(&str, &[&str])] = &[
        ("Core", &["run", "build", "check", "verify", "fix", "inspect", "bind", "dis", "fmt"]),
        ("Networking & Security", &["serve", "replay-http", "trace", "keygen"]),
        ("Project & CI", &["init", "test", "bench", "gate", "watch", "add", "doctor"]),
        ("Docs & AI", &["guide", "map", "deps", "explain", "doc", "completions"]),
        ("Tooling", &["repl", "lsp", "update", "version"]),
    ];
    for (title, names) in groups {
        out.push_str(&format!("{}\n", bold(&format!("{}:", title), color)));
        for &n in *names {
            if let Some(spec) = find_command(n) {
                let name_col = format!("{:<13}", spec.name);
                out.push_str(&format!("  {} {}\n", cyan(&name_col, color), spec.summary));
            }
        }
        out.push('\n');
    }
    out.push_str(&format!("{}\n", bold("Global flags:", color)));
    out.push_str(&format!("  {} {}\n", dim("-q, --quiet   ", color), "Suppress non-essential output"));
    out.push_str(&format!("  {} {}\n", dim("-v, --verbose ", color), "Emit extra diagnostic detail"));
    out.push_str(&format!("  {} {}\n", dim("--color=<m>   ", color), "Color mode: auto, always, or never"));
    out.push_str(&format!("  {} {}\n\n", dim("-h, --help    ", color), "Show help for any command"));
    out.push_str(&format!("{}\n", bold("Exit codes:", color)));
    out.push_str("  0  Success\n");
    out.push_str("  1  Runtime error or test failure\n");
    out.push_str("  2  CLI usage, invalid flag, or missing file\n");
    out.push_str("  3  Static error (lex/parse/import/type/static contract)\n");
    out.push_str("  4  Sandbox policy or .flb integrity/signature refusal\n");
    out.push_str("  5  Deterministic replay trace mismatch (R010)\n\n");
    out.push_str("Run 'flow <command> --help' for details on any command.\n");
    out.push_str("AI agents: run 'flow guide --ai' once to learn exact syntax, gotchas, and enabled builtins.\n");
    out
}

#[allow(dead_code)]
pub fn format_command_help(spec: &CommandSpec) -> String {
    format_command_help_colored(spec, false)
}

pub fn format_command_help_colored(spec: &CommandSpec, color: bool) -> String {
    use super::output::{bold, cyan};
    let mut out = String::new();
    out.push_str(&format!("{} — {}\n\n", bold(&format!("flow {}", spec.name), color), spec.summary));
    out.push_str(&format!("{}\n  {}\n", bold("Usage:", color), spec.usage));
    if !spec.allowed_flags.is_empty() {
        out.push_str(&format!("\n{}\n", bold("Flags:", color)));
        for f in spec.allowed_flags {
            let desc = describe_flag(f);
            let label = format!("{:<22}", flag_display(f));
            out.push_str(&format!("  {} {}\n", cyan(&label, color), desc));
        }
    }
    if !spec.notes.is_empty() {
        out.push_str(&format!("\n{}\n  {}\n", bold("Notes:", color), spec.notes));
    }
    out
}

fn flag_display(f: &str) -> String {
    if f.ends_with('=') {
        format!("{}<val>", f)
    } else {
        f.to_string()
    }
}

fn describe_flag(f: &str) -> &'static str {
    match f {
        "--json" => "Emit structured JSON output",
        "--write" => "Apply changes in place",
        "--check" => "Check without modifying; exit 3 on diff",
        "--trust" => "Allow capability escalation when locking a package",
        "--strict-policy" => "Fail closed (exit 4) on undeclared capabilities",
        "--strict-fmt" => "Treat formatting diffs as hard failures (exit 3) in gate",
        "--allow-all" => "Grant all sandbox capabilities (trusted local scripts only)",
        "--no-fs" => "Explicitly disable filesystem access",
        "--allow-read=" => "Allow fs.read inside directory",
        "--allow-write=" => "Allow fs.write inside directory",
        "--allow-net=" => "Allow net.http to matching host pattern",
        "--allow-env=" => "Allow env.read for matching key pattern",
        "--allow-ffi=" => "Allow extern target pattern (e.g. cmd:python*)",
        "--allow-db=" => "Allow db.sqlite inside directory or :memory:",
        "--allow-wasm=" => "Allow wasm.exec inside directory",
        "--max-steps=" => "VM instruction fuel cap (R007)",
        "--max-mem-mb=" => "Cumulative allocation cap in MB (R008)",
        "--timeout-ms=" => "Wall-clock execution timeout in ms (R009)",
        "--record=" => "Record side-effect trace JSON file",
        "--replay=" => "Replay side-effect trace JSON offline (R010)",
        "--fn=" => "Invoke a specific top-level function after module load",
        "--arg=" => "JSON argument(s) passed to --fn",
        "--pyi" => "Emit Python type stubs (.pyi)",
        "--dts" => "Emit TypeScript declarations (.d.ts)",
        "--json-schema" => "Emit JSON Schema",
        "--out=" => "Output path for built .flb bundle",
        "--template=" => "Starter template: cli, pipeline, worker, api, webhook, or edge-proxy",
        "--agent" => "Generate AGENTS.md with live compiler rules",
        "--filter=" => "Run only tests whose name contains substring",
        "--changed" => "Skip unchanged test files using .flow-cache/ hashes",
        "--fuzz" => "Fuzz pure functions with ensure contracts & shrink failures",
        "--fuzz-iters=" => "Number of fuzz trials per function (default 100)",
        "--seed=" => "Deterministic PRNG seed for --fuzz (default 42)",
        "--virtual-env" => "Use in-memory FS/env/HTTP mocks during tests",
        "--update-snapshots" => "Update __snapshots__/*.snap golden files",
        "--iters=" => "Number of benchmark iterations (default 50)",
        "--host=" => "Bind host address for flow serve (default 127.0.0.1)",
        "--port=" => "Bind TCP port for flow serve (default 8080)",
        "--max-conns=" => "Max concurrent TCP connections (1..=256, default 32)",
        "--workers=" => "Worker pool size for flow serve (default min(max_conns, 16))",
        "--max-body-bytes=" => "Max HTTP/WebSocket request payload size in bytes (default 1 MiB)",
        "--header-timeout-ms=" => "Wall-clock HTTP header & TLS handshake timeout in ms (default 5000)",
        "--body-timeout-ms=" => "Wall-clock HTTP request body timeout in ms (default 15000)",
        "--rate-limit=" => "Per-IP rate limit in requests/sec (429 on excess)",
        "--no-keep-alive" => "Disable HTTP/1.1 persistent keep-alive connections",
        "--tls-cert=" => "PEM certificate chain path for TLS 1.3 (--features tls)",
        "--tls-key=" => "PEM private key path for TLS 1.3 (--features tls)",
        "--ws-fn=" => "WebSocket message handler function name (RFC 6455 upgrade)",
        "--record-failures=" => "Directory to save redacted .req.json/.trace.json on 5xx errors",
        "--sign=" => "Ed25519 PKCS#8 private key file to sign .flb (--features crypto)",
        "--pubkey=" => "Ed25519 public key file or 64-char hex to verify .flb provenance",
        "--body=" => "Request body string or @path for flow replay-http SHA-256 check",
        "--from-py=" => "Generate Flow extern stubs from Python .pyi/.py signatures",
        "--from-dts=" => "Generate Flow extern stubs from TypeScript .d.ts declarations",
        "--quiet" | "-q" => "Suppress non-essential output",
        "--verbose" | "-v" => "Emit extra diagnostic detail",
        "--run" => "Execute target on file change",
        "--test" => "Run tests on file change",
        "--verify" => "Verify Trust Receipt on file change",
        "--ai" => "Emit token-budgeted AI agent specification",
        "--compact" => "Emit minimal single-screen cheat sheet",
        "--stdio" => "Accepted compatibility flag for LSP clients",
        "--slim" => "Install/update slim zero-dep binary",
        "--full" => "Install/update full feature binary",
        "--dry-run" => "Print installer command without executing",
        "--color=" => "Color mode: auto, always, or never",
        _ => "",
    }
}

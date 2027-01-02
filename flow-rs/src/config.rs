//! Zero-dependency `flow.toml` project config loader and `flow init` scaffolder.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use crate::capabilities::CapabilityPolicy;

#[derive(Debug, Clone, Default)]
pub struct ExternConfig {
    pub cmd: Vec<String>,
    pub mode: Option<String>, // "oneshot" | "persistent"
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct FlowConfig {
    pub allow_read: Vec<String>,
    pub allow_write: Vec<String>,
    pub allow_net: Vec<String>,
    pub allow_env: Vec<String>,
    pub allow_ffi: Vec<String>,
    pub allow_db: Vec<String>,
    pub allow_wasm: Vec<String>,
    pub max_steps: Option<u64>,
    pub max_mem_mb: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub cmd_timeout_ms: Option<u64>,
    pub taint_check: Option<String>, // "error" | "warn" | "off"
    pub externs: HashMap<String, ExternConfig>,
    pub mock_fs: BTreeMap<String, String>,
    pub mock_env: BTreeMap<String, String>,
    pub mock_http: BTreeMap<String, String>,
}

/// Strips TOML `#` comments outside single- and double-quoted strings.
fn strip_toml_comment(raw: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut prev_bs = false;
    for (i, ch) in raw.char_indices() {
        if in_double {
            if ch == '"' && !prev_bs {
                in_double = false;
            }
            prev_bs = ch == '\\' && !prev_bs;
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => {
                    in_double = true;
                    prev_bs = false;
                }
                '\'' => in_single = true,
                '#' => return &raw[..i],
                _ => {}
            }
        }
    }
    raw
}

fn parse_string_array(raw: &str) -> Vec<String> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if inner.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut prev_bs = false;
    for ch in inner.chars() {
        if in_double {
            if ch == '"' && !prev_bs {
                in_double = false;
            } else if ch == '\\' && !prev_bs {
                prev_bs = true;
                continue;
            } else {
                cur.push(ch);
            }
            prev_bs = false;
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                ',' => {
                    let s = cur.trim().to_string();
                    if !s.is_empty() {
                        out.push(s);
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

pub fn load_flow_toml(script_path: &str) -> Option<FlowConfig> {
    let p = Path::new(script_path);
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let toml_path = dir.join("flow.toml");
    let text = fs::read_to_string(&toml_path).ok()?;
    let mut cfg = FlowConfig::default();
    let mut section = String::new();

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();

        if let Some(ext_name) = section.strip_prefix("extern.") {
            let entry = cfg.externs.entry(ext_name.trim().to_string()).or_default();
            match key {
                "cmd" => entry.cmd = parse_string_array(val),
                "mode" => entry.mode = Some(val.trim_matches('"').trim_matches('\'').to_string()),
                "timeout_ms" => entry.timeout_ms = val.parse::<u64>().ok().filter(|&n| n > 0),
                _ => {}
            }
            continue;
        }
        let unquoted_key = key.trim_matches('"').trim_matches('\'').to_string();
        let unquoted_val = val.trim_matches('"').trim_matches('\'').to_string();
        match section.as_str() {
            "test.mocks.fs" => {
                cfg.mock_fs.insert(unquoted_key.replace('\\', "/"), unquoted_val);
                continue;
            }
            "test.mocks.env" => {
                cfg.mock_env.insert(unquoted_key, unquoted_val);
                continue;
            }
            "test.mocks.http" => {
                cfg.mock_http.insert(unquoted_key, unquoted_val);
                continue;
            }
            _ => {}
        }

        if section == "sandbox" || section.is_empty() {
            match key {
                "allow_read" => cfg.allow_read = parse_string_array(val),
                "allow_write" => cfg.allow_write = parse_string_array(val),
                "allow_net" => cfg.allow_net = parse_string_array(val),
                "allow_env" => cfg.allow_env = parse_string_array(val),
                "allow_ffi" => cfg.allow_ffi = parse_string_array(val),
                "allow_db" => cfg.allow_db = parse_string_array(val),
                "allow_wasm" => cfg.allow_wasm = parse_string_array(val),
                "max_steps" => cfg.max_steps = val.parse::<u64>().ok(),
                "max_mem_mb" => cfg.max_mem_mb = val.parse::<u64>().ok().filter(|&n| n > 0),
                "timeout_ms" => cfg.timeout_ms = val.parse::<u64>().ok().filter(|&n| n > 0),
                "cmd_timeout_ms" => cfg.cmd_timeout_ms = val.parse::<u64>().ok().filter(|&n| n > 0),
                "taint_check" => cfg.taint_check = Some(val.trim_matches('"').trim_matches('\'').to_string()),
                _ => {}
            }
        }
    }
    Some(cfg)
}

impl FlowConfig {
    pub fn to_policy(&self) -> CapabilityPolicy {
        let mut p = CapabilityPolicy::with_dirs(
            !self.allow_read.is_empty(),
            !self.allow_write.is_empty(),
            !self.allow_net.is_empty(),
            !self.allow_env.is_empty(),
            !self.allow_ffi.is_empty(),
            self.allow_read.clone(),
            self.allow_write.clone(),
            self.allow_net.clone(),
            self.allow_env.clone(),
            self.allow_ffi.clone(),
        )
        .with_db_dirs(self.allow_db.clone())
        .with_wasm_dirs(self.allow_wasm.clone());
        if let Some(ms) = self.cmd_timeout_ms {
            p = p.with_cmd_timeout_ms(ms);
        }
        p
    }
}

pub fn init_project(dir: &str) -> Result<(), String> {
    init_project_with_options(dir, "cli", None)
}

pub fn init_project_with_options(dir: &str, template: &str, agents_md: Option<&str>) -> Result<(), String> {
    let root = Path::new(dir);
    let tests_dir = root.join("tests");
    fs::create_dir_all(&tests_dir).map_err(|e| format!("Failed creating {}: {}", tests_dir.display(), e))?;

    let toml_path = root.join("flow.toml");
    if !toml_path.exists() {
        let content = match template {
            "worker" => r#"[project]
name = "my-flow-worker"
version = "0.1.0"

[sandbox]
# Grant only the specific worker command(s) you trust:
allow_read = []
allow_write = []
allow_net = []
allow_env = []
allow_ffi = ["cmd-worker:python*"]
allow_db = []
allow_wasm = []
max_steps = 500000
cmd_timeout_ms = 5000
"#,
            "api" => r#"[project]
name = "my-flow-api"
version = "0.1.0"

[sandbox]
allow_read = []
allow_write = []
allow_net = ["api.example.com"]
allow_env = []
allow_ffi = []
allow_db = []
allow_wasm = []
max_steps = 500000
cmd_timeout_ms = 5000
"#,
            "webhook" => r#"[project]
name = "my-flow-webhook"
version = "0.1.0"

[sandbox]
# Grant only the webhook secret env key and outbound endpoint you need:
allow_read = []
allow_write = []
allow_net = []
allow_env = ["WEBHOOK_SECRET"]
allow_ffi = []
allow_db = []
allow_wasm = []
max_steps = 250000
cmd_timeout_ms = 5000
"#,
            "edge-proxy" => r#"[project]
name = "my-flow-edge-proxy"
version = "0.1.0"

[sandbox]
# Allow-list only the upstream host(s) this proxy may contact:
allow_read = []
allow_write = []
allow_net = ["upstream.example.com"]
allow_env = []
allow_ffi = []
allow_db = []
allow_wasm = []
max_steps = 250000
cmd_timeout_ms = 5000
"#,
            _ => r#"[project]
name = "my-flow-app"
version = "0.1.0"

[sandbox]
# Deny-by-default unless explicitly listed below:
allow_read = []
allow_write = []
allow_net = []
allow_env = []
allow_ffi = []
allow_db = []
allow_wasm = []
max_steps = 500000
cmd_timeout_ms = 5000
"#,
        };
        fs::write(&toml_path, content).map_err(|e| format!("Failed writing flow.toml: {}", e))?;
    }

    let main_path = root.join("main.fl");
    if !main_path.exists() {
        let content = match template {
            "pipeline" => r#"fn score(n: Int) -> Int
  require n >= 0
  ensure result >= 0
{
  n * n
}

let total = range(1, 10)
  |> filter(|x| => x % 2 == 0)
  |> map(|x| => score(x))
  |> reduce(0, |acc, x| => acc + x)

print(str(total))
"#,
            "worker" => r#"extern "cmd-worker:python worker.py" fn analyze(payload: String) -> Result<String, String>

fn run_job(text: String) -> Result<String, String>
  require len_str(text) > 0
{
  analyze(text)
}

match run_job("hello from Flow") {
  Ok(res) => print(res)
  Err(err) => print("worker error: " + err)
}
"#,
            "api" => r#"import "std/http"

fn fetch_status(url: String) -> Result<String, String>
  require len_str(url) > 0
{
  http_get(url)
}

match fetch_status("https://api.example.com/health") {
  Ok(body) => print(body)
  Err(err) => print("request blocked or failed: " + err)
}
"#,
            "webhook" => r#"import "std/hash"
import "std/env"
import "std/json"

fn verify_signature(payload: String, sig_hex: String, secret: String) -> Bool
  require len_str(secret) > 0
{
  hmac_sha256(secret, payload) == sig_hex
}

fn handle_webhook(payload: String, sig_hex: String) -> Result<String, String> {
  let secret = env_get("WEBHOOK_SECRET")?
  if !verify_signature(payload, sig_hex, secret) {
    Err("invalid webhook signature")
  } else {
    json_get_str(payload, "event")
  }
}

print("webhook handler ready")
"#,
            "edge-proxy" => r#"import "std/http"
import "std/map"

fn proxy_json(url: String, token: String) -> Result<Map<String, String>, String>
  require len_str(url) > 0
{
  let headers: Map<String, String> = map_new() |> map_set("Authorization", "Bearer " + token)
  http_fetch("GET", url, headers, "")
}

match proxy_json("https://upstream.example.com/v1/status", "demo-token") {
  Ok(resp) => match map_get(resp, "body") {
    Ok(b) => print(b)
    Err(e) => print("missing body: " + e)
  }
  Err(err) => print("proxy blocked or failed: " + err)
}
"#,
            _ => r#"fn greet(name: String) -> String
  require len_str(name) > 0
{
  "Hello, " + name + "!"
}

let msg = "Flow" |> greet()
print(msg)
"#,
        };
        fs::write(&main_path, content).map_err(|e| format!("Failed writing main.fl: {}", e))?;
    }

    if template == "worker" {
        let worker_path = root.join("worker.py");
        if !worker_path.exists() {
            let py = r#"import json, sys

# Persistent NDJSON worker for `extern "cmd-worker:python worker.py"`
# Protocol: request  {"id": N, "args": [...]}
#           response {"id": N, "ok": true, "value": ...} | {"id": N, "ok": false, "error": "..."}
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req_id = None
    try:
        req = json.loads(line)
        req_id = req.get("id")
        args = req.get("args", [])
        text = args[0] if isinstance(args, list) and args else ""
        reply = {
            "id": req_id,
            "ok": True,
            "value": json.dumps({"length": len(text), "echo": text}),
        }
    except Exception as exc:
        reply = {"id": req_id, "ok": False, "error": str(exc)}
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()
"#;
            fs::write(&worker_path, py).map_err(|e| format!("Failed writing worker.py: {}", e))?;
        }
    }

    let test_path = tests_dir.join("basic.fl");
    if !test_path.exists() {
        let content = r#"fn double(n: Int) -> Int
  ensure result == n * 2
{
  n * 2
}

test "double multiplies by two" {
  assert(double(21) == 42, "expected 42")
}
"#;
        fs::write(&test_path, content).map_err(|e| format!("Failed writing tests/basic.fl: {}", e))?;
    }

    if let Some(guide) = agents_md {
        let agents_path = root.join("AGENTS.md");
        fs::write(&agents_path, guide).map_err(|e| format!("Failed writing AGENTS.md: {}", e))?;
    }
    Ok(())
}

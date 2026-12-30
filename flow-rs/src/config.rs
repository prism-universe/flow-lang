//! Zero-dependency `flow.toml` project config loader and `flow init` scaffolder.

use std::fs;
use std::path::Path;

use crate::capabilities::CapabilityPolicy;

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
}

fn parse_string_array(raw: &str) -> Vec<String> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if inner.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        let p = part.trim().trim_matches('"').trim_matches('\'');
        if !p.is_empty() {
            out.push(p.to_string());
        }
    }
    out
}

pub fn load_flow_toml(script_path: &str) -> Option<FlowConfig> {
    let p = Path::new(script_path);
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let toml_path = dir.join("flow.toml");
    let text = fs::read_to_string(&toml_path).ok()?;
    let mut cfg = FlowConfig::default();
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "allow_read" => cfg.allow_read = parse_string_array(val),
            "allow_write" => cfg.allow_write = parse_string_array(val),
            "allow_net" => cfg.allow_net = parse_string_array(val),
            "allow_env" => cfg.allow_env = parse_string_array(val),
            "allow_ffi" => cfg.allow_ffi = parse_string_array(val),
            "allow_db" => cfg.allow_db = parse_string_array(val),
            "allow_wasm" => cfg.allow_wasm = parse_string_array(val),
            "max_steps" => cfg.max_steps = val.parse::<u64>().ok(),
            _ => {}
        }
    }
    Some(cfg)
}

impl FlowConfig {
    pub fn to_policy(&self) -> CapabilityPolicy {
        CapabilityPolicy::with_dirs(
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
        .with_wasm_dirs(self.allow_wasm.clone())
    }
}

pub fn init_project(dir: &str) -> Result<(), String> {
    let root = Path::new(dir);
    let tests_dir = root.join("tests");
    fs::create_dir_all(&tests_dir).map_err(|e| format!("Failed creating {}: {}", tests_dir.display(), e))?;

    let toml_path = root.join("flow.toml");
    if !toml_path.exists() {
        let content = r#"[project]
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
"#;
        fs::write(&toml_path, content).map_err(|e| format!("Failed writing flow.toml: {}", e))?;
    }

    let main_path = root.join("main.fl");
    if !main_path.exists() {
        let content = r#"fn greet(name: String) -> String
  require len_str(name) > 0
{
  "Hello, " + name + "!"
}

let msg = "Flow" |> greet()
print(msg)
"#;
        fs::write(&main_path, content).map_err(|e| format!("Failed writing main.fl: {}", e))?;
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
    Ok(())
}

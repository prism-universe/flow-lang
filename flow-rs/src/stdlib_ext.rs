//! Optional Cargo feature-gated stdlib modules (`regex`, `http`, `sqlite`, `wasm`).
//! When built with default features (zero external dependencies), every function returns
//! a typed `Err(...)` instructing which Cargo feature enables it.

use crate::vm::{FlowVM, Value};

pub fn enabled_features() -> Vec<String> {
    #[allow(unused_mut)]
    let mut feats = Vec::new();
    #[cfg(feature = "http")]
    feats.push("http".to_string());
    #[cfg(feature = "regex")]
    feats.push("regex".to_string());
    #[cfg(feature = "sqlite")]
    feats.push("sqlite".to_string());
    #[cfg(feature = "wasm")]
    feats.push("wasm".to_string());
    #[cfg(feature = "ai")]
    feats.push("ai".to_string());
    feats
}

// ==================== std/regex (--features regex) ====================

#[cfg(feature = "regex")]
pub fn regex_match(vm: &FlowVM, pattern: &str, text: &str) -> Value {
    match regex::Regex::new(pattern) {
        Ok(re) => vm.make_ok(Value::Bool(re.is_match(text))),
        Err(e) => vm.make_err(format!("Invalid regex: {}", e)),
    }
}

#[cfg(not(feature = "regex"))]
pub fn regex_match(vm: &FlowVM, _pattern: &str, _text: &str) -> Value {
    vm.make_err("Feature 'regex' not enabled in this build. Rebuild with: cargo build --release --features regex")
}

#[cfg(feature = "regex")]
pub fn regex_find(vm: &FlowVM, pattern: &str, text: &str) -> Value {
    match regex::Regex::new(pattern) {
        Ok(re) => match re.find(text) {
            Some(m) => vm.make_ok(Value::Str(m.as_str().to_string())),
            None => vm.make_err("No match found"),
        },
        Err(e) => vm.make_err(format!("Invalid regex: {}", e)),
    }
}

#[cfg(not(feature = "regex"))]
pub fn regex_find(vm: &FlowVM, _pattern: &str, _text: &str) -> Value {
    vm.make_err("Feature 'regex' not enabled in this build. Rebuild with: cargo build --release --features regex")
}

#[cfg(feature = "regex")]
pub fn regex_find_all(vm: &FlowVM, pattern: &str, text: &str) -> Value {
    match regex::Regex::new(pattern) {
        Ok(re) => {
            let matches: Vec<Value> = re.find_iter(text).map(|m| Value::Str(m.as_str().to_string())).collect();
            vm.make_ok(Value::List(matches))
        }
        Err(e) => vm.make_err(format!("Invalid regex: {}", e)),
    }
}

#[cfg(not(feature = "regex"))]
pub fn regex_find_all(vm: &FlowVM, _pattern: &str, _text: &str) -> Value {
    vm.make_err("Feature 'regex' not enabled in this build. Rebuild with: cargo build --release --features regex")
}

#[cfg(feature = "regex")]
pub fn regex_replace(vm: &FlowVM, pattern: &str, text: &str, repl: &str) -> Value {
    match regex::Regex::new(pattern) {
        Ok(re) => vm.make_ok(Value::Str(re.replace_all(text, repl).into_owned())),
        Err(e) => vm.make_err(format!("Invalid regex: {}", e)),
    }
}

#[cfg(not(feature = "regex"))]
pub fn regex_replace(vm: &FlowVM, _pattern: &str, _text: &str, _repl: &str) -> Value {
    vm.make_err("Feature 'regex' not enabled in this build. Rebuild with: cargo build --release --features regex")
}

#[cfg(feature = "regex")]
pub fn regex_captures(vm: &FlowVM, pattern: &str, text: &str) -> Value {
    match regex::Regex::new(pattern) {
        Ok(re) => match re.captures(text) {
            Some(caps) => {
                let out: Vec<Value> = (0..caps.len())
                    .map(|i| Value::Str(caps.get(i).map(|m| m.as_str().to_string()).unwrap_or_default()))
                    .collect();
                vm.make_ok(Value::List(out))
            }
            None => vm.make_err("No match found"),
        },
        Err(e) => vm.make_err(format!("Invalid regex: {}", e)),
    }
}

#[cfg(not(feature = "regex"))]
pub fn regex_captures(vm: &FlowVM, _pattern: &str, _text: &str) -> Value {
    vm.make_err("Feature 'regex' not enabled in this build. Rebuild with: cargo build --release --features regex")
}

// ==================== std/http (--features http) ====================

#[cfg(feature = "http")]
fn send_http_checked_opts(
    vm: &FlowVM,
    method: &str,
    start_url: &str,
    body: Option<(&str, &str)>,
    extra_auth: Option<&str>,
    extra_headers: &std::collections::BTreeMap<String, String>,
    return_meta: bool,
) -> Value {
    use std::io::Read;
    use std::time::Duration;

    const DEFAULT_HTTP_TIMEOUT_MS: u64 = 15_000;
    const MAX_HTTP_BODY_BYTES: u64 = 4 * 1024 * 1024;
    let timeout_ms = std::env::var("FLOW_HTTP_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_HTTP_TIMEOUT_MS);

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_millis(timeout_ms)))
        .build()
        .into();

    let mut cur_url = start_url.to_string();
    let mut cur_method = method.to_ascii_uppercase();
    let mut cur_body = body;
    let has_ct_header = extra_headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("content-type"));

    for _hop in 0..=5 {
        if let Some(msg) = vm.policy.check_net(&cur_url) {
            return vm.make_err(msg);
        }
        let resp_res = match cur_method.as_str() {
            "GET" => {
                let mut req = agent.get(&cur_url);
                if let Some(auth) = extra_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.call()
            }
            "DELETE" => {
                let mut req = agent.delete(&cur_url);
                if let Some(auth) = extra_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.call()
            }
            "HEAD" => {
                let mut req = agent.head(&cur_url);
                if let Some(auth) = extra_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.call()
            }
            "POST" => {
                let (b, ct) = cur_body.unwrap_or(("", "application/octet-stream"));
                let mut req = agent.post(&cur_url);
                if !has_ct_header {
                    req = req.header("Content-Type", ct);
                }
                if let Some(auth) = extra_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.send(b)
            }
            "PUT" => {
                let (b, ct) = cur_body.unwrap_or(("", "application/octet-stream"));
                let mut req = agent.put(&cur_url);
                if !has_ct_header {
                    req = req.header("Content-Type", ct);
                }
                if let Some(auth) = extra_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.send(b)
            }
            "PATCH" => {
                let (b, ct) = cur_body.unwrap_or(("", "application/octet-stream"));
                let mut req = agent.patch(&cur_url);
                if !has_ct_header {
                    req = req.header("Content-Type", ct);
                }
                if let Some(auth) = extra_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.send(b)
            }
            other => return vm.make_err(format!("Unsupported HTTP method: {:?}", other)),
        };
        let mut resp = match resp_res {
            Ok(r) => r,
            Err(e) => return vm.make_err(format!("HTTP error: {}", e)),
        };
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                return vm.make_err(format!("HTTP redirect {} missing Location header", status));
            };
            let next_url = if loc.contains("://") {
                loc.to_string()
            } else {
                match crate::stdlib_pure::url_join(vm, &cur_url, loc) {
                    Value::Variant { tag: 0, payload, .. } => match *payload {
                        Value::Str(s) => s,
                        _ => return vm.make_err("Invalid redirect Location URL"),
                    },
                    _ => return vm.make_err(format!("Invalid redirect Location: {:?}", loc)),
                }
            };
            if let Some(msg) = vm.policy.check_net(&next_url) {
                return vm.make_err(format!("Redirect blocked — {}", msg));
            }
            if status == 303 || ((status == 301 || status == 302) && cur_method == "POST") {
                cur_method = "GET".to_string();
                cur_body = None;
            }
            cur_url = next_url;
            continue;
        }
        if !return_meta && status >= 400 {
            return vm.make_err(format!("HTTP status {}", status));
        }
        let resp_ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let mut raw = Vec::new();
        if let Err(e) = resp
            .body_mut()
            .as_reader()
            .take(MAX_HTTP_BODY_BYTES + 1)
            .read_to_end(&mut raw)
        {
            return vm.make_err(format!("Failed reading HTTP response: {}", e));
        }
        if raw.len() as u64 > MAX_HTTP_BODY_BYTES {
            return vm.make_err(format!(
                "HTTP response body exceeded {} byte limit",
                MAX_HTTP_BODY_BYTES
            ));
        }
        let text = match String::from_utf8(raw) {
            Ok(t) => t,
            Err(e) => return vm.make_err(format!("HTTP response is not valid UTF-8: {}", e)),
        };
        if return_meta {
            let mut m = std::collections::BTreeMap::new();
            m.insert("status".to_string(), Value::Str(status.to_string()));
            m.insert("body".to_string(), Value::Str(text));
            m.insert("content_type".to_string(), Value::Str(resp_ct));
            m.insert(
                "ok".to_string(),
                Value::Str(if (200..=299).contains(&status) { "true" } else { "false" }.to_string()),
            );
            return vm.make_ok(Value::Map(m));
        }
        return vm.make_ok(Value::Str(text));
    }
    vm.make_err("Too many HTTP redirects (max 5)")
}

#[cfg(feature = "http")]
fn send_http_checked(
    vm: &FlowVM,
    method: &str,
    start_url: &str,
    body: Option<(&str, &str)>,
    extra_auth: Option<&str>,
) -> Value {
    let empty = std::collections::BTreeMap::new();
    send_http_checked_opts(vm, method, start_url, body, extra_auth, &empty, false)
}

#[cfg(feature = "http")]
fn run_http(vm: &FlowVM, method: &str, url: &str, body: Option<(&str, &str)>) -> Value {
    send_http_checked(vm, method, url, body, None)
}

#[cfg(feature = "http")]
pub fn http_get(vm: &FlowVM, url: &str) -> Value {
    run_http(vm, "GET", url, None)
}

#[cfg(not(feature = "http"))]
pub fn http_get(vm: &FlowVM, url: &str) -> Value {
    if let Some(msg) = vm.policy.check_net(url) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'http' not enabled in this build. Rebuild with: cargo build --release --features http")
}

#[cfg(feature = "http")]
pub fn http_post(vm: &FlowVM, url: &str, body: &str, content_type: &str) -> Value {
    run_http(vm, "POST", url, Some((body, content_type)))
}

#[cfg(not(feature = "http"))]
pub fn http_post(vm: &FlowVM, url: &str, _body: &str, _content_type: &str) -> Value {
    if let Some(msg) = vm.policy.check_net(url) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'http' not enabled in this build. Rebuild with: cargo build --release --features http")
}

#[cfg(feature = "http")]
pub fn http_request(vm: &FlowVM, method: &str, url: &str, body: &str, content_type: &str) -> Value {
    let payload = if body.is_empty() && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "DELETE") {
        None
    } else {
        Some((body, content_type))
    };
    run_http(vm, method, url, payload)
}

#[cfg(not(feature = "http"))]
pub fn http_request(vm: &FlowVM, _method: &str, url: &str, _body: &str, _content_type: &str) -> Value {
    if let Some(msg) = vm.policy.check_net(url) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'http' not enabled in this build. Rebuild with: cargo build --release --features http")
}

#[cfg(feature = "http")]
pub fn http_get_headers(
    vm: &FlowVM,
    url: &str,
    headers: &std::collections::BTreeMap<String, String>,
) -> Value {
    send_http_checked_opts(vm, "GET", url, None, None, headers, false)
}

#[cfg(not(feature = "http"))]
pub fn http_get_headers(
    vm: &FlowVM,
    url: &str,
    _headers: &std::collections::BTreeMap<String, String>,
) -> Value {
    if let Some(msg) = vm.policy.check_net(url) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'http' not enabled in this build. Rebuild with: cargo build --release --features http")
}

#[cfg(feature = "http")]
pub fn http_post_json(
    vm: &FlowVM,
    url: &str,
    body: &str,
    headers: &std::collections::BTreeMap<String, String>,
) -> Value {
    send_http_checked_opts(vm, "POST", url, Some((body, "application/json")), None, headers, false)
}

#[cfg(not(feature = "http"))]
pub fn http_post_json(
    vm: &FlowVM,
    url: &str,
    _body: &str,
    _headers: &std::collections::BTreeMap<String, String>,
) -> Value {
    if let Some(msg) = vm.policy.check_net(url) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'http' not enabled in this build. Rebuild with: cargo build --release --features http")
}

#[cfg(feature = "http")]
pub fn http_fetch(
    vm: &FlowVM,
    method: &str,
    url: &str,
    headers: &std::collections::BTreeMap<String, String>,
    body: &str,
) -> Value {
    let payload = if body.is_empty() && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "DELETE") {
        None
    } else {
        let default_ct = if body.trim_start().starts_with('{') || body.trim_start().starts_with('[') {
            "application/json"
        } else {
            "application/octet-stream"
        };
        Some((body, default_ct))
    };
    send_http_checked_opts(vm, method, url, payload, None, headers, true)
}

#[cfg(not(feature = "http"))]
pub fn http_fetch(
    vm: &FlowVM,
    _method: &str,
    url: &str,
    _headers: &std::collections::BTreeMap<String, String>,
    _body: &str,
) -> Value {
    if let Some(msg) = vm.policy.check_net(url) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'http' not enabled in this build. Rebuild with: cargo build --release --features http")
}

// ==================== std/sqlite (--features sqlite) ====================

#[cfg(feature = "sqlite")]
fn with_sqlite<T, F>(vm: &mut FlowVM, path: &str, f: F) -> Result<T, String>
where
    F: FnOnce(&rusqlite::Connection) -> Result<T, String>,
{
    if path == ":memory:" {
        if vm.sqlite_mem.is_none() {
            let conn = rusqlite::Connection::open_in_memory().map_err(|e| format!("SQLite error: {}", e))?;
            // Block ATTACH DATABASE at the SQLite engine level so SQL cannot escape :memory:
            conn.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED, 0)
                .map_err(|e| format!("Failed disabling SQLite ATTACH: {}", e))?;
            vm.sqlite_mem = Some(conn);
        }
        let conn = vm.sqlite_mem.as_ref().unwrap();
        f(conn)
    } else {
        let conn = rusqlite::Connection::open(path).map_err(|e| format!("SQLite error: {}", e))?;
        // Block ATTACH DATABASE so SQL cannot escape the allowed --allow-db directory
        conn.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED, 0)
            .map_err(|e| format!("Failed disabling SQLite ATTACH: {}", e))?;
        f(&conn)
    }
}

#[cfg(feature = "sqlite")]
pub fn db_exec(vm: &mut FlowVM, path: &str, sql: &str) -> Value {
    if let Some(msg) = vm.policy.check_db(path) {
        return vm.make_err(msg);
    }
    let res = with_sqlite(vm, path, |conn| {
        conn.execute_batch(sql).map_err(|e| format!("SQLite exec error: {}", e))?;
        Ok(conn.changes() as i64)
    });
    match res {
        Ok(n) => vm.make_ok(Value::Int(n)),
        Err(e) => vm.make_err(e),
    }
}

#[cfg(not(feature = "sqlite"))]
pub fn db_exec(vm: &FlowVM, path: &str, _sql: &str) -> Value {
    if let Some(msg) = vm.policy.check_db(path) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'sqlite' not enabled in this build. Rebuild with: cargo build --release --features sqlite")
}

#[cfg(feature = "sqlite")]
pub fn db_query(vm: &mut FlowVM, path: &str, sql: &str) -> Value {
    if let Some(msg) = vm.policy.check_db(path) {
        return vm.make_err(msg);
    }
    let res = with_sqlite(vm, path, |conn| {
        let mut stmt = conn.prepare(sql).map_err(|e| format!("SQLite prepare error: {}", e))?;
        let col_count = stmt.column_count();
        let header: Vec<Value> = stmt.column_names().map(|n| Value::Str(n.to_string())).collect();
        let mut out = vec![Value::List(header)];
        let mut rows = stmt.query([]).map_err(|e| format!("SQLite query error: {}", e))?;
        while let Ok(Some(row)) = rows.next() {
            let mut vals = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let s = match row.get_ref(i) {
                    Ok(rusqlite::types::ValueRef::Null) => String::new(),
                    Ok(rusqlite::types::ValueRef::Integer(n)) => n.to_string(),
                    Ok(rusqlite::types::ValueRef::Real(f)) => f.to_string(),
                    Ok(rusqlite::types::ValueRef::Text(t)) => String::from_utf8_lossy(t).into_owned(),
                    Ok(rusqlite::types::ValueRef::Blob(b)) => format!("<blob:{}B>", b.len()),
                    Err(_) => String::new(),
                };
                vals.push(Value::Str(s));
            }
            out.push(Value::List(vals));
        }
        Ok(out)
    });
    match res {
        Ok(rows) => vm.make_ok(Value::List(rows)),
        Err(e) => vm.make_err(e),
    }
}

#[cfg(not(feature = "sqlite"))]
pub fn db_query(vm: &FlowVM, path: &str, _sql: &str) -> Value {
    if let Some(msg) = vm.policy.check_db(path) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'sqlite' not enabled in this build. Rebuild with: cargo build --release --features sqlite")
}

#[cfg(feature = "sqlite")]
pub fn db_exec_params(vm: &mut FlowVM, path: &str, sql: &str, params: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_db(path) {
        return vm.make_err(msg);
    }
    let str_params: Vec<String> = params.iter().map(|v| v.format_flow()).collect();
    let res = with_sqlite(vm, path, |conn| {
        let mut stmt = conn.prepare(sql).map_err(|e| format!("SQLite prepare error: {}", e))?;
        let refs: Vec<&dyn rusqlite::ToSql> = str_params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let changed = stmt.execute(refs.as_slice()).map_err(|e| format!("SQLite exec error: {}", e))?;
        Ok(changed as i64)
    });
    match res {
        Ok(n) => vm.make_ok(Value::Int(n)),
        Err(e) => vm.make_err(e),
    }
}

#[cfg(not(feature = "sqlite"))]
pub fn db_exec_params(vm: &FlowVM, path: &str, _sql: &str, _params: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_db(path) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'sqlite' not enabled in this build. Rebuild with: cargo build --release --features sqlite")
}

#[cfg(feature = "sqlite")]
pub fn db_query_params(vm: &mut FlowVM, path: &str, sql: &str, params: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_db(path) {
        return vm.make_err(msg);
    }
    let str_params: Vec<String> = params.iter().map(|v| v.format_flow()).collect();
    let res = with_sqlite(vm, path, |conn| {
        let mut stmt = conn.prepare(sql).map_err(|e| format!("SQLite prepare error: {}", e))?;
        let col_count = stmt.column_count();
        let header: Vec<Value> = stmt.column_names().map(|n| Value::Str(n.to_string())).collect();
        let mut out = vec![Value::List(header)];
        let refs: Vec<&dyn rusqlite::ToSql> = str_params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let mut rows = stmt.query(refs.as_slice()).map_err(|e| format!("SQLite query error: {}", e))?;
        while let Ok(Some(row)) = rows.next() {
            let mut vals = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let s = match row.get_ref(i) {
                    Ok(rusqlite::types::ValueRef::Null) => String::new(),
                    Ok(rusqlite::types::ValueRef::Integer(n)) => n.to_string(),
                    Ok(rusqlite::types::ValueRef::Real(f)) => f.to_string(),
                    Ok(rusqlite::types::ValueRef::Text(t)) => String::from_utf8_lossy(t).into_owned(),
                    Ok(rusqlite::types::ValueRef::Blob(b)) => format!("<blob:{}B>", b.len()),
                    Err(_) => String::new(),
                };
                vals.push(Value::Str(s));
            }
            out.push(Value::List(vals));
        }
        Ok(out)
    });
    match res {
        Ok(rows) => vm.make_ok(Value::List(rows)),
        Err(e) => vm.make_err(e),
    }
}

#[cfg(not(feature = "sqlite"))]
pub fn db_query_params(vm: &FlowVM, path: &str, _sql: &str, _params: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_db(path) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'sqlite' not enabled in this build. Rebuild with: cargo build --release --features sqlite")
}

// ==================== std/wasm (--features wasm) ====================

#[cfg(feature = "wasm")]
pub fn wasm_call_i64(vm: &FlowVM, path: &str, func_name: &str, args: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => return vm.make_err(format!("Failed reading WASM module {:?}: {}", path, e)),
    };
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    let engine = wasmi::Engine::new(&config);
    let module = match wasmi::Module::new(&engine, &bytes) {
        Ok(m) => m,
        Err(e) => return vm.make_err(format!("WASM compile error: {}", e)),
    };
    let mut store = wasmi::Store::new(&engine, ());
    if let Err(e) = store.set_fuel(vm.wasm_fuel) {
        return vm.make_err(format!("WASM fuel error: {}", e));
    }
    let linker = <wasmi::Linker<()>>::new(&engine);
    let instance = match linker.instantiate_and_start(&mut store, &module) {
        Ok(inst) => inst,
        Err(e) => return vm.make_err(format!("WASM instantiate error: {}", e)),
    };
    let func = match instance.get_func(&store, func_name) {
        Some(f) => f,
        None => return vm.make_err(format!("WASM export not found: {:?}", func_name)),
    };
    let params: Vec<wasmi::Val> = args
        .iter()
        .map(|v| match v {
            Value::Int(n) => wasmi::Val::I64(*n),
            _ => wasmi::Val::I64(0),
        })
        .collect();
    let mut results = vec![wasmi::Val::I64(0)];
    if let Err(e) = func.call(&mut store, &params, &mut results) {
        return vm.make_err(format!("WASM execution error: {}", e));
    }
    match results.first() {
        Some(wasmi::Val::I64(n)) => vm.make_ok(Value::Int(*n)),
        Some(wasmi::Val::I32(n)) => vm.make_ok(Value::Int(*n as i64)),
        other => vm.make_err(format!("Unexpected WASM return value: {:?}", other)),
    }
}

#[cfg(not(feature = "wasm"))]
pub fn wasm_call_i64(vm: &FlowVM, path: &str, _func_name: &str, _args: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'wasm' not enabled in this build. Rebuild with: cargo build --release --features wasm")
}

/// String/memory ABI: module exports `memory`, optional `alloc(i32) -> i32`,
/// and `<func>(ptr: i32, len: i32) -> i64` packing `(out_ptr << 32) | out_len`.
#[cfg(feature = "wasm")]
pub fn wasm_call_str(vm: &FlowVM, path: &str, func_name: &str, input: &str) -> Value {
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => return vm.make_err(format!("Failed reading WASM module {:?}: {}", path, e)),
    };
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    let engine = wasmi::Engine::new(&config);
    let module = match wasmi::Module::new(&engine, &bytes) {
        Ok(m) => m,
        Err(e) => return vm.make_err(format!("WASM compile error: {}", e)),
    };
    let mut store = wasmi::Store::new(&engine, ());
    if let Err(e) = store.set_fuel(vm.wasm_fuel) {
        return vm.make_err(format!("WASM fuel error: {}", e));
    }
    let linker = <wasmi::Linker<()>>::new(&engine);
    let instance = match linker.instantiate_and_start(&mut store, &module) {
        Ok(inst) => inst,
        Err(e) => return vm.make_err(format!("WASM instantiate error: {}", e)),
    };
    let memory = match instance.get_memory(&store, "memory") {
        Some(m) => m,
        None => return vm.make_err("WASM module must export linear 'memory'"),
    };
    let in_bytes = input.as_bytes();
    let in_ptr: i32 = match instance.get_typed_func::<i32, i32>(&store, "alloc") {
        Ok(alloc) => match alloc.call(&mut store, in_bytes.len() as i32) {
            Ok(p) => p,
            Err(e) => return vm.make_err(format!("WASM alloc error: {}", e)),
        },
        Err(_) => 0,
    };
    if in_ptr < 0 {
        return vm.make_err("WASM alloc returned negative pointer");
    }
    if let Err(e) = memory.write(&mut store, in_ptr as usize, in_bytes) {
        return vm.make_err(format!("WASM memory write out of bounds: {}", e));
    }
    let func = match instance.get_typed_func::<(i32, i32), i64>(&store, func_name) {
        Ok(f) => f,
        Err(e) => return vm.make_err(format!("WASM export {:?} must have signature (i32, i32) -> i64: {}", func_name, e)),
    };
    let packed = match func.call(&mut store, (in_ptr, in_bytes.len() as i32)) {
        Ok(v) => v as u64,
        Err(e) => return vm.make_err(format!("WASM execution error: {}", e)),
    };
    let out_ptr = (packed >> 32) as usize;
    let out_len = (packed & 0xffff_ffff) as usize;
    let mut out_buf = vec![0u8; out_len];
    if let Err(e) = memory.read(&store, out_ptr, &mut out_buf) {
        return vm.make_err(format!("WASM memory read out of bounds: {}", e));
    }
    match String::from_utf8(out_buf) {
        Ok(s) => vm.make_ok(Value::Str(s)),
        Err(_) => vm.make_err("WASM returned non-UTF-8 bytes"),
    }
}

#[cfg(not(feature = "wasm"))]
pub fn wasm_call_str(vm: &FlowVM, path: &str, _func_name: &str, _input: &str) -> Value {
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'wasm' not enabled in this build. Rebuild with: cargo build --release --features wasm")
}

// ==================== std/ai (cosine_similarity pure; LLM calls via --features ai) ====================

pub fn cosine_similarity(vm: &FlowVM, a: &[Value], b: &[Value]) -> Value {
    if a.len() != b.len() {
        return vm.make_err(format!("Vector length mismatch: {} vs {}", a.len(), b.len()));
    }
    if a.is_empty() {
        return vm.make_err("Vectors must be non-empty");
    }
    let mut dot = 0.0f64;
    let mut na = 0.0f64;
    let mut nb = 0.0f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let (Value::Float(fx), Value::Float(fy)) = (x, y) else {
            return vm.make_err("cosine_similarity expects List<Float>");
        };
        dot += fx * fy;
        na += fx * fx;
        nb += fy * fy;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom == 0.0 {
        return vm.make_err("Zero-magnitude vector in cosine_similarity");
    }
    vm.make_ok(Value::Float(dot / denom))
}

#[cfg(feature = "ai")]
fn run_llm_call(vm: &FlowVM, endpoint: &str, api_key: &str, model: &str, prompt: &str, json_mode: bool) -> Value {
    use crate::error::json_escape;
    let rf = if json_mode { ",\"response_format\":{\"type\":\"json_object\"}" } else { "" };
    let body = format!(
        "{{\"model\":{},\"messages\":[{{\"role\":\"user\",\"content\":{}}}]{}}}",
        json_escape(model),
        json_escape(prompt),
        rf
    );
    let auth_header = if api_key.is_empty() {
        None
    } else {
        Some(format!("Bearer {}", api_key))
    };
    send_http_checked(vm, "POST", endpoint, Some((&body, "application/json")), auth_header.as_deref())
}

#[cfg(feature = "ai")]
pub fn ai_complete(vm: &FlowVM, endpoint: &str, api_key: &str, model: &str, prompt: &str) -> Value {
    run_llm_call(vm, endpoint, api_key, model, prompt, false)
}

#[cfg(not(feature = "ai"))]
pub fn ai_complete(vm: &FlowVM, endpoint: &str, _api_key: &str, _model: &str, _prompt: &str) -> Value {
    if let Some(msg) = vm.policy.check_net(endpoint) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'ai' not enabled in this build. Rebuild with: cargo build --release --features ai")
}

#[cfg(feature = "ai")]
pub fn ai_json(vm: &FlowVM, endpoint: &str, api_key: &str, model: &str, prompt: &str) -> Value {
    run_llm_call(vm, endpoint, api_key, model, prompt, true)
}

#[cfg(not(feature = "ai"))]
pub fn ai_json(vm: &FlowVM, endpoint: &str, _api_key: &str, _model: &str, _prompt: &str) -> Value {
    if let Some(msg) = vm.policy.check_net(endpoint) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'ai' not enabled in this build. Rebuild with: cargo build --release --features ai")
}

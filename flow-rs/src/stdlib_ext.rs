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

// ==================== std/http (--features http) ====================

#[cfg(feature = "http")]
fn run_http(vm: &FlowVM, method: &str, url: &str, body: Option<(&str, &str)>) -> Value {
    if let Some(msg) = vm.policy.check_net(url) {
        return vm.make_err(msg);
    }
    let m = method.to_ascii_uppercase();
    let res = match m.as_str() {
        "GET" => ureq::get(url).call(),
        "DELETE" => ureq::delete(url).call(),
        "HEAD" => ureq::head(url).call(),
        "POST" => {
            let (b, ct) = body.unwrap_or(("", "application/octet-stream"));
            ureq::post(url).header("Content-Type", ct).send(b)
        }
        "PUT" => {
            let (b, ct) = body.unwrap_or(("", "application/octet-stream"));
            ureq::put(url).header("Content-Type", ct).send(b)
        }
        "PATCH" => {
            let (b, ct) = body.unwrap_or(("", "application/octet-stream"));
            ureq::patch(url).header("Content-Type", ct).send(b)
        }
        other => return vm.make_err(format!("Unsupported HTTP method: {:?}", other)),
    };
    match res {
        Ok(mut resp) => match resp.body_mut().read_to_string() {
            Ok(text) => vm.make_ok(Value::Str(text)),
            Err(e) => vm.make_err(format!("Failed reading HTTP response: {}", e)),
        },
        Err(e) => vm.make_err(format!("HTTP error: {}", e)),
    }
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

// ==================== std/sqlite (--features sqlite) ====================

#[cfg(feature = "sqlite")]
fn with_sqlite<T, F>(vm: &mut FlowVM, path: &str, f: F) -> Result<T, String>
where
    F: FnOnce(&rusqlite::Connection) -> Result<T, String>,
{
    if path == ":memory:" {
        if vm.sqlite_mem.is_none() {
            let conn = rusqlite::Connection::open_in_memory().map_err(|e| format!("SQLite error: {}", e))?;
            vm.sqlite_mem = Some(conn);
        }
        let conn = vm.sqlite_mem.as_ref().unwrap();
        f(conn)
    } else {
        let conn = rusqlite::Connection::open(path).map_err(|e| format!("SQLite error: {}", e))?;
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
    if let Err(e) = store.set_fuel(1_000_000) {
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

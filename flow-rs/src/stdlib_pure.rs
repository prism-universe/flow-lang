//! Zero-dependency pure-Rust standard library modules for Flow v0.6:
//! `std/base64`, `std/bytes`, `std/path`, `std/url`, `std/template`,
//! `std/log`, `std/uuid` (OS entropy), and `std/time` (Howard Hinnant calendar + mock clock).

use std::collections::BTreeMap;

use crate::error::json_escape;
use crate::vm::{FlowVM, Value};

// ==================== std/base64 (base64, hex, url percent-encoding) ====================

const B64_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_CHARS[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_CHARS[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { B64_CHARS[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_CHARS[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

fn b64_val(b: u8) -> Result<u32, String> {
    match b {
        b'A'..=b'Z' => Ok((b - b'A') as u32),
        b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
        b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("Invalid base64 byte: {:?}", b as char)),
    }
}

pub fn b64_decode(input: &str) -> Result<String, String> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.len() % 4 != 0 {
        return Err("Invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    for chunk in cleaned.chunks(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        let c = if pad1 { 0 } else { b64_val(chunk[2])? };
        let d = if pad2 { 0 } else { b64_val(chunk[3])? };
        if pad1 && !pad2 {
            return Err("Invalid base64 padding".to_string());
        }
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad1 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad2 {
            out.push((n & 0xff) as u8);
        }
    }
    String::from_utf8(out).map_err(|_| "Decoded base64 is not valid UTF-8".to_string())
}

pub fn hex_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("Invalid hex char: {:?}", b as char)),
    }
}

pub fn hex_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("Invalid hex length (must be even)".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    String::from_utf8(out).map_err(|_| "Decoded hex is not valid UTF-8".to_string())
}

pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn url_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("Incomplete percent-escape in URL".to_string());
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "URL-decoded bytes are not valid UTF-8".to_string())
}

// ==================== std/bytes (represented as List<Int>, 0..=255) ====================

pub fn bytes_from_str(s: &str) -> Value {
    Value::List(s.bytes().map(|b| Value::Int(b as i64)).collect())
}

pub fn bytes_to_str(vm: &FlowVM, bs: &[Value]) -> Value {
    let mut raw = Vec::with_capacity(bs.len());
    for v in bs {
        match v {
            Value::Int(n) if (0..=255).contains(n) => raw.push(*n as u8),
            Value::Int(n) => return vm.make_err(format!("Byte out of range 0..=255: {}", n)),
            _ => return vm.make_err("Expected List<Int> for bytes"),
        }
    }
    match String::from_utf8(raw) {
        Ok(s) => vm.make_ok(Value::Str(s)),
        Err(_) => vm.make_err("Bytes are not valid UTF-8"),
    }
}

pub fn bytes_slice(bs: &[Value], start: i64, end: i64) -> Value {
    let len = bs.len() as i64;
    let s = start.clamp(0, len) as usize;
    let e = end.clamp(s as i64, len) as usize;
    Value::List(bs[s..e].to_vec())
}

// ==================== std/path (cross-platform normalized paths) ====================

pub fn path_normalize(raw: &str) -> String {
    let unified = raw.replace('\\', "/");
    let is_abs = unified.starts_with('/');
    let mut prefix = String::new();
    let rest = if unified.len() >= 2 && unified.as_bytes()[0].is_ascii_alphabetic() && unified.as_bytes()[1] == b':' {
        prefix = unified[..2].to_string();
        &unified[2..]
    } else {
        unified.as_str()
    };
    let drive_abs = rest.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = stack.last() {
                    if *last != ".." {
                        stack.pop();
                        continue;
                    }
                }
                if !is_abs && !drive_abs {
                    stack.push("..");
                }
            }
            seg => stack.push(seg),
        }
    }
    let joined = stack.join("/");
    if !prefix.is_empty() {
        if drive_abs {
            format!("{}/{}", prefix, joined)
        } else if joined.is_empty() {
            prefix
        } else {
            format!("{}/{}", prefix, joined)
        }
    } else if is_abs {
        format!("/{}", joined)
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

pub fn path_join(a: &str, b: &str) -> String {
    let b_u = b.replace('\\', "/");
    if b_u.starts_with('/') || (b_u.len() >= 2 && b_u.as_bytes()[1] == b':') {
        return path_normalize(&b_u);
    }
    if a.is_empty() {
        return path_normalize(&b_u);
    }
    path_normalize(&format!("{}/{}", a, b))
}

fn path_basename(raw: &str) -> &str {
    let s = raw.trim_end_matches(['/', '\\']);
    match s.rfind(['/', '\\']) {
        Some(idx) => &s[idx + 1..],
        None => s,
    }
}

pub fn path_ext(raw: &str) -> String {
    let base = path_basename(raw);
    match base.rfind('.') {
        Some(idx) if idx > 0 => base[idx + 1..].to_string(),
        _ => String::new(),
    }
}

pub fn path_stem(raw: &str) -> String {
    let base = path_basename(raw);
    match base.rfind('.') {
        Some(idx) if idx > 0 => base[..idx].to_string(),
        _ => base.to_string(),
    }
}

// ==================== std/url ====================

pub fn url_parse(vm: &FlowVM, raw: &str) -> Value {
    let (scheme, rest) = match raw.split_once("://") {
        Some((sc, r)) if !sc.is_empty() && sc.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) => {
            (sc.to_ascii_lowercase(), r)
        }
        _ => return vm.make_err(format!("Invalid URL (missing scheme://): {:?}", raw)),
    };
    let (before_frag, fragment) = match rest.split_once('#') {
        Some((b, f)) => (b, f),
        None => (rest, ""),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((b, q)) => (b, q),
        None => (before_frag, ""),
    };
    let (authority, path) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], &before_query[idx..]),
        None => (before_query, "/"),
    };
    if authority.is_empty() {
        return vm.make_err(format!("Invalid URL (missing host): {:?}", raw));
    }
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if host_port.starts_with('[') {
        // IPv6 literal
        match host_port.find(']') {
            Some(end) => {
                let h = &host_port[..=end];
                let p = host_port[end + 1..].strip_prefix(':').unwrap_or("");
                (h, p)
            }
            None => return vm.make_err(format!("Invalid IPv6 host in URL: {:?}", raw)),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => (host_port, ""),
        }
    };
    if host.is_empty() {
        return vm.make_err(format!("Invalid URL (empty host): {:?}", raw));
    }
    let mut map = BTreeMap::new();
    map.insert("scheme".to_string(), Value::Str(scheme));
    map.insert("host".to_string(), Value::Str(host.to_string()));
    map.insert("port".to_string(), Value::Str(port.to_string()));
    map.insert("path".to_string(), Value::Str(path.to_string()));
    map.insert("query".to_string(), Value::Str(query.to_string()));
    map.insert("fragment".to_string(), Value::Str(fragment.to_string()));
    vm.make_ok(Value::Map(map))
}

pub fn url_join(vm: &FlowVM, base: &str, rel: &str) -> Value {
    if rel.contains("://") {
        return vm.make_ok(Value::Str(rel.to_string()));
    }
    let parsed = match url_parse(vm, base) {
        Value::Variant { tag: 0, payload, .. } => *payload,
        err => return err,
    };
    let Value::Map(m) = parsed else { return vm.make_err("Failed parsing base URL") };
    let get = |k: &str| match m.get(k) {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    let scheme = get("scheme");
    let host = get("host");
    let port = get("port");
    let origin = if port.is_empty() {
        format!("{}://{}", scheme, host)
    } else {
        format!("{}://{}:{}", scheme, host, port)
    };
    if rel.starts_with("//") {
        return vm.make_ok(Value::Str(format!("{}:{}", scheme, rel)));
    }
    if rel.starts_with('/') {
        return vm.make_ok(Value::Str(format!("{}{}", origin, rel)));
    }
    let base_path = get("path");
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    let combined = format!("{}{}", dir, rel);
    let (p, q) = match combined.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (combined.as_str(), None),
    };
    let norm = path_normalize(p);
    let full = match q {
        Some(qs) => format!("{}{}?{}", origin, norm, qs),
        None => format!("{}{}", origin, norm),
    };
    vm.make_ok(Value::Str(full))
}

pub fn url_query_params(vm: &FlowVM, raw: &str) -> Value {
    let qs = raw.split_once('#').map(|(a, _)| a).unwrap_or(raw);
    let query = match qs.split_once('?') {
        Some((_, q)) => q,
        None if qs.contains("://") => "",
        None => qs,
    };
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (rk, rv) = pair.split_once('=').unwrap_or((pair, ""));
        let k = match url_decode(rk) {
            Ok(s) => s,
            Err(e) => return vm.make_err(e),
        };
        let v = match url_decode(rv) {
            Ok(s) => s,
            Err(e) => return vm.make_err(e),
        };
        map.insert(k, Value::Str(v));
    }
    vm.make_ok(Value::Map(map))
}

/// Parses URL query strings preserving duplicate keys as `Map<String, List<String>>`.
pub fn url_query_params_all(vm: &FlowVM, raw: &str) -> Value {
    let qs = raw.split_once('#').map(|(a, _)| a).unwrap_or(raw);
    let query = match qs.split_once('?') {
        Some((_, q)) => q,
        None if qs.contains("://") => "",
        None => qs,
    };
    let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (rk, rv) = pair.split_once('=').unwrap_or((pair, ""));
        let k = match url_decode(rk) {
            Ok(s) => s,
            Err(e) => return vm.make_err(e),
        };
        let v = match url_decode(rv) {
            Ok(s) => s,
            Err(e) => return vm.make_err(e),
        };
        grouped.entry(k).or_default().push(Value::Str(v));
    }
    let out = grouped.into_iter().map(|(k, vs)| (k, Value::List(vs))).collect();
    vm.make_ok(Value::Map(out))
}

/// Encodes `Map<String, String>` as `application/x-www-form-urlencoded`.
pub fn form_encode(fields: &BTreeMap<String, Value>) -> String {
    let mut parts = Vec::with_capacity(fields.len());
    for (k, v) in fields {
        let vs = match v {
            Value::Str(s) => s.clone(),
            other => other.format_flow(),
        };
        parts.push(format!("{}={}", url_encode(k), url_encode(&vs)));
    }
    parts.join("&")
}

/// Parses an HTTP `Cookie` header (`a=1; b=2`) into `Map<String, String>`.
pub fn parse_cookies(header: &str) -> Value {
    let mut map = BTreeMap::new();
    for part in header.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let kt = k.trim();
            if !kt.is_empty() {
                map.insert(kt.to_string(), Value::Str(v.trim().to_string()));
            }
        }
    }
    Value::Map(map)
}

/// Matches a URL route pattern (e.g. `/users/:id/files/*rest`) against a request path.
/// Returns `Ok(params)` on match or `Err("no match")` otherwise.
pub fn route_match(vm: &FlowVM, pattern: &str, path: &str) -> Value {
    let clean_path = path.split_once('?').map(|(p, _)| p).unwrap_or(path);
    let pat_segs: Vec<&str> = pattern.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = clean_path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    let mut params: BTreeMap<String, Value> = BTreeMap::new();
    for (i, pseg) in pat_segs.iter().enumerate() {
        if let Some(name) = pseg.strip_prefix('*') {
            let rest = path_segs[i..].join("/");
            let decoded = match url_decode(&rest) {
                Ok(s) => s,
                Err(_) => rest,
            };
            if !name.is_empty() {
                params.insert(name.to_string(), Value::Str(decoded));
            }
            return vm.make_ok(Value::Map(params));
        }
        let Some(actual) = path_segs.get(i) else {
            return vm.make_err("no match");
        };
        if let Some(name) = pseg.strip_prefix(':') {
            let decoded = match url_decode(actual) {
                Ok(s) => s,
                Err(_) => (*actual).to_string(),
            };
            params.insert(name.to_string(), Value::Str(decoded));
        } else if pseg != actual {
            return vm.make_err("no match");
        }
    }
    if pat_segs.len() != path_segs.len() {
        return vm.make_err("no match");
    }
    vm.make_ok(Value::Map(params))
}

/// Constructs a canonical `HttpResp` record (`body`, `headers`, `status`).
pub fn make_http_resp(status: i64, content_type: &str, body: &str) -> Value {
    let mut hdrs = BTreeMap::new();
    if !content_type.is_empty() {
        hdrs.insert("Content-Type".to_string(), Value::Str(content_type.to_string()));
    }
    Value::Record(Box::new(crate::vm::RecordData {
        type_id: 0,
        type_name: std::rc::Rc::from("HttpResp"),
        field_names: std::rc::Rc::from(vec![
            "body".to_string(),
            "headers".to_string(),
            "status".to_string(),
        ]),
        fields: vec![Value::Str(body.to_string()), Value::Map(hdrs), Value::Int(status)],
    }))
}

/// Constant-time string byte equality check (avoids timing side-channels on tokens/MACs).
pub fn const_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff: u8 = (ab.len() ^ bb.len()) as u8;
    for i in 0..max_len {
        let x = if i < ab.len() { ab[i] } else { 0 };
        let y = if i < bb.len() { bb[i] } else { 0 };
        diff |= x ^ y;
    }
    diff == 0 && ab.len() == bb.len()
}

/// Constant-time webhook HMAC-SHA256 verification.
/// Strips an optional `sha256=` prefix (case-insensitive) from `sig_hex`.
pub fn verify_hmac_sha256(secret: &str, payload: &str, sig_hex: &str) -> bool {
    let expected = hmac_sha256_hex(secret.as_bytes(), payload.as_bytes());
    let cleaned = sig_hex.trim();
    let stripped = if cleaned.len() >= 7 && cleaned[..7].eq_ignore_ascii_case("sha256=") {
        &cleaned[7..]
    } else {
        cleaned
    };
    const_time_eq(&expected, &stripped.to_ascii_lowercase())
}

/// Builds a Server-Sent Events (`text/event-stream`) `HttpResp` from a list of event payloads.
pub fn make_sse_resp(events: &[Value]) -> Value {
    let mut body = String::new();
    for ev in events {
        let text = match ev {
            Value::Str(s) => s.clone(),
            other => other.format_flow(),
        };
        for line in text.split('\n') {
            let clean = line.trim_end_matches('\r');
            body.push_str("data: ");
            body.push_str(clean);
            body.push('\n');
        }
        body.push('\n');
    }
    let mut hdrs = BTreeMap::new();
    hdrs.insert("Content-Type".to_string(), Value::Str("text/event-stream; charset=utf-8".to_string()));
    hdrs.insert("Cache-Control".to_string(), Value::Str("no-cache".to_string()));
    hdrs.insert("X-Accel-Buffering".to_string(), Value::Str("no".to_string()));
    Value::Record(Box::new(crate::vm::RecordData {
        type_id: 0,
        type_name: std::rc::Rc::from("HttpResp"),
        field_names: std::rc::Rc::from(vec![
            "body".to_string(),
            "headers".to_string(),
            "status".to_string(),
        ]),
        fields: vec![Value::Str(body), Value::Map(hdrs), Value::Int(200)],
    }))
}

/// Returns a copy of an `HttpResp` record with standard CORS headers applied.
pub fn resp_with_cors(resp: &Value, allow_origin: &str) -> Result<Value, String> {
    let Value::Record(r) = resp else {
        return Err("resp_with_cors expects an HttpResp record".to_string());
    };
    let mut status = 200i64;
    let mut body = String::new();
    let mut hdrs = BTreeMap::new();
    for (fname, fval) in r.field_names.iter().zip(r.fields.iter()) {
        match (fname.as_str(), fval) {
            ("status", Value::Int(i)) => status = *i,
            ("body", Value::Str(s)) => body = s.clone(),
            ("headers", Value::Map(m)) => hdrs = m.clone(),
            _ => {}
        }
    }
    let clean_origin: String = allow_origin
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect();
    hdrs.insert("Access-Control-Allow-Origin".to_string(), Value::Str(clean_origin.clone()));
    hdrs.insert(
        "Access-Control-Allow-Methods".to_string(),
        Value::Str("GET, POST, PUT, PATCH, DELETE, OPTIONS".to_string()),
    );
    hdrs.insert(
        "Access-Control-Allow-Headers".to_string(),
        Value::Str("Content-Type, Authorization, X-Request-Id".to_string()),
    );
    if clean_origin != "*" {
        hdrs.insert("Vary".to_string(), Value::Str("Origin".to_string()));
    }
    Ok(Value::Record(Box::new(crate::vm::RecordData {
        type_id: r.type_id,
        type_name: r.type_name.clone(),
        field_names: std::rc::Rc::from(vec![
            "body".to_string(),
            "headers".to_string(),
            "status".to_string(),
        ]),
        fields: vec![Value::Str(body), Value::Map(hdrs), Value::Int(status)],
    })))
}

// ==================== std/template (HTML-escaped {{key}} interpolation) ====================

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn render_template(tpl: &str, vars: &BTreeMap<String, Value>) -> String {
    let mut out = String::with_capacity(tpl.len());
    let mut rest = tpl;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let key = after_open[..end].trim();
            if let Some(val) = vars.get(key) {
                out.push_str(&html_escape(&val.format_flow()));
            } else {
                out.push_str(&rest[start..start + 2 + end + 2]);
            }
            rest = &after_open[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

// ==================== std/log (structured JSON lines) ====================

/// Returns true if a log/header/trace key is likely a secret credential and must be redacted.
pub fn is_secret_key(key: &str) -> bool {
    let kl = key.trim().to_ascii_lowercase();
    matches!(
        kl.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x_api_key"
            | "api-key"
            | "api_key"
            | "apikey"
            | "x-auth-token"
            | "jwt"
            | "session"
            | "session_id"
            | "session-id"
    ) || kl.contains("token")
        || kl.contains("secret")
        || kl.contains("password")
        || kl.contains("passwd")
        || kl.contains("credential")
        || kl.contains("api_key")
        || kl.contains("api-key")
        || kl.contains("private_key")
        || kl.contains("private-key")
        || kl.contains("access_key")
        || kl.contains("access-key")
}

/// Redacts sensitive values inside a string map (returns a cloned redacted copy).
pub fn redact_secret_map(
    map: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    map.iter()
        .map(|(k, v)| {
            if is_secret_key(k) {
                (k.clone(), "[REDACTED]".to_string())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

pub fn emit_log(vm: &mut FlowVM, level: &str, msg: &str, fields: &BTreeMap<String, Value>) {
    let ts = format_iso8601(vm.now_ms());
    let mut line = format!("{{\"ts\":{},\"level\":{},\"msg\":{}", json_escape(&ts), json_escape(level), json_escape(msg));
    for (k, v) in fields {
        line.push(',');
        line.push_str(&json_escape(k));
        line.push(':');
        if is_secret_key(k) {
            line.push_str("\"[REDACTED]\"");
        } else {
            line.push_str(&json_escape(&v.format_flow()));
        }
    }
    line.push('}');
    let _ = writeln!(vm.stdout, "{}", line);
}

// ==================== std/time (Howard Hinnant civil-from-days / days-from-civil) ====================

/// Converts days since Unix epoch (1970-01-01) to (year, month 1..=12, day 1..=31).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

/// Converts (year, month 1..=12, day 1..=31) to days since Unix epoch (1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe as i64 - 719_468
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(y) { 29 } else { 28 },
        _ => 0,
    }
}

pub fn format_iso8601(ms: i64) -> String {
    let total_secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", year, month, day, hour, min, sec, millis)
}

pub fn parse_iso8601(s: &str) -> Result<i64, String> {
    let s = s.trim();
    if s.len() < 20 || &s[4..5] != "-" || &s[7..8] != "-" || !matches!(&s[10..11], "T" | "t" | " ") {
        return Err(format!("Invalid ISO-8601 timestamp: {:?}", s));
    }
    let year = s[0..4].parse::<i64>().map_err(|_| format!("Invalid year in {:?}", s))?;
    let month = s[5..7].parse::<u32>().map_err(|_| format!("Invalid month in {:?}", s))?;
    let day = s[8..10].parse::<u32>().map_err(|_| format!("Invalid day in {:?}", s))?;
    let hour = s[11..13].parse::<i64>().map_err(|_| format!("Invalid hour in {:?}", s))?;
    let min = s[14..16].parse::<i64>().map_err(|_| format!("Invalid minute in {:?}", s))?;
    let sec = s[17..19].parse::<i64>().map_err(|_| format!("Invalid second in {:?}", s))?;
    if &s[13..14] != ":" || &s[16..17] != ":" {
        return Err(format!("Invalid time separator in {:?}", s));
    }
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return Err(format!("Invalid calendar date in {:?}", s));
    }
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=59).contains(&sec) {
        return Err(format!("Invalid time of day in {:?}", s));
    }
    let mut rest = &s[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            return Err(format!("Invalid fractional seconds in {:?}", s));
        }
        let frac = &after_dot[..digits_len];
        let mut norm = frac.chars().take(3).collect::<String>();
        while norm.len() < 3 {
            norm.push('0');
        }
        millis = norm.parse::<i64>().map_err(|_| format!("Invalid millis in {:?}", s))?;
        rest = &after_dot[digits_len..];
    }
    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() == 6 && &rest[3..4] == ":" {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let oh = rest[1..3].parse::<i64>().map_err(|_| format!("Invalid tz offset hour in {:?}", s))?;
        let om = rest[4..6].parse::<i64>().map_err(|_| format!("Invalid tz offset min in {:?}", s))?;
        sign * (oh * 3600 + om * 60)
    } else {
        return Err(format!("Invalid or missing timezone in {:?}", s));
    };
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec - offset_secs;
    Ok(secs * 1000 + millis)
}

// ==================== std/uuid (zero-dep OS entropy) ====================

#[cfg(windows)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(h_algorithm: *mut std::ffi::c_void, pb_buffer: *mut u8, cb_buffer: u32, dw_flags: u32) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let status = unsafe {
        BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    };
    if status != 0 {
        Err(format!("BCryptGenRandom failed with NTSTATUS 0x{:08x}", status as u32))
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| format!("Failed opening /dev/urandom: {}", e))?;
    f.read_exact(buf).map_err(|e| format!("Failed reading /dev/urandom: {}", e))
}

#[cfg(not(any(windows, unix)))]
fn fill_os_random(_buf: &mut [u8]) -> Result<(), String> {
    Err("OS random entropy unsupported on this platform".to_string())
}

fn format_uuid(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn uuid_v4() -> Result<String, String> {
    let mut b = [0u8; 16];
    fill_os_random(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122/9562 variant
    Ok(format_uuid(&b))
}

pub fn uuid_v7(now_ms: i64) -> Result<String, String> {
    let mut b = [0u8; 16];
    fill_os_random(&mut b)?;
    let ts = now_ms.max(0) as u64;
    b[0] = ((ts >> 40) & 0xff) as u8;
    b[1] = ((ts >> 32) & 0xff) as u8;
    b[2] = ((ts >> 24) & 0xff) as u8;
    b[3] = ((ts >> 16) & 0xff) as u8;
    b[4] = ((ts >> 8) & 0xff) as u8;
    b[5] = (ts & 0xff) as u8;
    b[6] = (b[6] & 0x0f) | 0x70; // version 7
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 9562 variant
    Ok(format_uuid(&b))
}

// ==================== std/csv (RFC 4180 parser & serializer) ====================

pub fn csv_parse_rfc4180(input: &str) -> Result<Vec<Vec<String>>, String> {
    let src = input.strip_prefix('\u{feff}').unwrap_or(input);
    let chars: Vec<char> = src.chars().collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if in_quotes {
            if c == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    field.push('"');
                    i += 2;
                } else {
                    in_quotes = false;
                    i += 1;
                }
            } else {
                field.push(c);
                i += 1;
            }
        } else {
            match c {
                '"' if field.is_empty() && !field_started => {
                    in_quotes = true;
                    field_started = true;
                    i += 1;
                }
                ',' => {
                    row.push(std::mem::take(&mut field));
                    field_started = false;
                    i += 1;
                }
                '\r' => {
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty() && !field_started) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                    field_started = false;
                    i += if i + 1 < chars.len() && chars[i + 1] == '\n' { 2 } else { 1 };
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty() && !field_started) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                    field_started = false;
                    i += 1;
                }
                _ => {
                    field.push(c);
                    field_started = true;
                    i += 1;
                }
            }
        }
    }
    if in_quotes {
        return Err("Unterminated quoted field in CSV".to_string());
    }
    if !field.is_empty() || !row.is_empty() || field_started {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

pub fn csv_stringify(rows: &[Value]) -> Result<String, String> {
    let mut lines = Vec::with_capacity(rows.len());
    for row in rows {
        let Value::List(cols) = row else {
            return Err("csv_stringify expects List<List<String>>".to_string());
        };
        let mut cells = Vec::with_capacity(cols.len());
        for cell in cols {
            let s = match cell {
                Value::Str(s) => s.clone(),
                other => other.format_flow(),
            };
            if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
                cells.push(format!("\"{}\"", s.replace('"', "\"\"")));
            } else {
                cells.push(s);
            }
        }
        lines.push(cells.join(","));
    }
    Ok(lines.join("\n"))
}

// ==================== std/hash (HMAC-SHA256 & FIPS 180-4 SHA-512) ====================

pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = crate::stdlib::sha256_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = crate::stdlib::sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for b in key_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    let outer_hash = crate::stdlib::sha256_bytes(&outer);
    hex_encode(&outer_hash)
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

pub fn sha512_hex(data: &[u8]) -> String {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u128) * 8;
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                chunk[i * 8], chunk[i * 8 + 1], chunk[i * 8 + 2], chunk[i * 8 + 3],
                chunk[i * 8 + 4], chunk[i * 8 + 5], chunk[i * 8 + 6], chunk[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|x| format!("{:016x}", x)).collect()
}

// ==================== std/toml (flat + [section] dot-key parser) ====================

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
        } else if in_single {
            if c == '\'' {
                in_single = false;
            }
        } else {
            match c {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn unquote_scalar(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        let mut out = String::new();
        let mut chars = t[1..t.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => return Err(format!("Unsupported escape '\\{}'", other)),
                    None => return Err("Trailing backslash in quoted string".to_string()),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        Ok(t[1..t.len() - 1].to_string())
    } else {
        Ok(t.to_string())
    }
}

pub fn toml_parse_flat(input: &str) -> Result<BTreeMap<String, Value>, String> {
    let src = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut out = BTreeMap::new();
    let mut section = String::new();

    for (lineno, raw_line) in src.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(name) = rest.strip_suffix(']') else {
                return Err(format!("TOML line {}: unterminated section header", lineno + 1));
            };
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(format!("TOML line {}: empty section header", lineno + 1));
            }
            section = trimmed.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("TOML line {}: expected key = value", lineno + 1));
        };
        let key = unquote_scalar(k)?;
        if key.is_empty() {
            return Err(format!("TOML line {}: empty key", lineno + 1));
        }
        let val = unquote_scalar(v)?;
        let full_key = if section.is_empty() {
            key
        } else {
            format!("{}.{}", section, key)
        };
        out.insert(full_key, Value::Str(val));
    }
    Ok(out)
}

// ==================== std/yaml (clean subset: comments, nested dot-keys, scalars) ====================

pub fn yaml_parse_flat(input: &str) -> Result<BTreeMap<String, Value>, String> {
    let src = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut out = BTreeMap::new();
    let mut stack: Vec<(usize, String)> = Vec::new();

    for (lineno, raw_line) in src.lines().enumerate() {
        let stripped_comment = strip_toml_comment(raw_line);
        let trimmed = stripped_comment.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        if trimmed.starts_with("- ") {
            return Err(format!("YAML line {}: list items are not supported in flat map parser", lineno + 1));
        }
        let indent = raw_line.chars().take_while(|c| *c == ' ').count();
        let Some((raw_k, raw_v)) = stripped_comment.trim_start().split_once(':') else {
            return Err(format!("YAML line {}: expected 'key: value'", lineno + 1));
        };
        let key = unquote_scalar(raw_k)?;
        if key.is_empty() {
            return Err(format!("YAML line {}: empty key", lineno + 1));
        }
        while let Some((top_indent, _)) = stack.last() {
            if *top_indent >= indent {
                stack.pop();
            } else {
                break;
            }
        }
        let full_key = if stack.is_empty() {
            key.clone()
        } else {
            let prefix: Vec<&str> = stack.iter().map(|(_, k)| k.as_str()).collect();
            format!("{}.{}", prefix.join("."), key)
        };
        let val_trimmed = raw_v.trim();
        if val_trimmed.is_empty() {
            stack.push((indent, key));
        } else {
            out.insert(full_key, Value::Str(unquote_scalar(val_trimmed)?));
        }
    }
    Ok(out)
}

pub fn yaml_stringify(map: &BTreeMap<String, Value>) -> String {
    let mut lines = Vec::with_capacity(map.len());
    for (k, v) in map {
        let s = match v {
            Value::Str(s) => s.clone(),
            other => other.format_flow(),
        };
        let needs_quote = s.is_empty()
            || s.contains(':')
            || s.contains('#')
            || s.contains('\n')
            || s.starts_with(' ')
            || s.ends_with(' ');
        if needs_quote {
            lines.push(format!("{}: {}", k, json_escape(&s)));
        } else {
            lines.push(format!("{}: {}", k, s));
        }
    }
    lines.join("\n")
}

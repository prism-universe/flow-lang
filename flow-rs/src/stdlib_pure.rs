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

pub fn emit_log(vm: &mut FlowVM, level: &str, msg: &str, fields: &BTreeMap<String, Value>) {
    let ts = format_iso8601(vm.now_ms());
    let mut line = format!("{{\"ts\":{},\"level\":{},\"msg\":{}", json_escape(&ts), json_escape(level), json_escape(msg));
    for (k, v) in fields {
        line.push(',');
        line.push_str(&json_escape(k));
        line.push(':');
        line.push_str(&json_escape(&v.format_flow()));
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

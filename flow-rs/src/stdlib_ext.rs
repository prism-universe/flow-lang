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
    #[cfg(feature = "tls")]
    feats.push("tls".to_string());
    #[cfg(feature = "crypto")]
    feats.push("crypto".to_string());
    feats
}

/// Returns the Cargo feature required by a builtin name (if any).
pub fn required_feature_for_builtin(name: &str) -> Option<&'static str> {
    match name {
        "regex_match" | "regex_find" | "regex_find_all" | "regex_replace" | "regex_captures" => Some("regex"),
        "http_get" | "http_post" | "http_request" | "http_get_headers" | "http_post_json"
        | "http_fetch" | "http_fetch_retry" | "http_batch" => Some("http"),
        "db_exec" | "db_query" | "db_exec_params" | "db_query_params" => Some("sqlite"),
        "wasm_call_i64" | "wasm_call_str" | "wasm_call_f64" | "wasm_call_f64_list" | "wasm_call_bytes" => Some("wasm"),
        "ai_complete" | "ai_json" => Some("ai"),
        _ => None,
    }
}

/// Returns sorted unique Cargo features needed by `builtins` that are NOT compiled into this binary.
pub fn missing_features_for_builtins(builtins: &[String]) -> Vec<String> {
    let enabled = enabled_features();
    let mut missing = std::collections::BTreeSet::new();
    for b in builtins {
        if let Some(feat) = required_feature_for_builtin(b) {
            if !enabled.iter().any(|e| e == feat) {
                missing.insert(feat.to_string());
            }
        }
    }
    missing.into_iter().collect()
}

/// Formats an actionable install/rebuild hint for missing slim-vs-full features.
pub fn format_feature_install_hint(missing: &[String]) -> String {
    if missing.is_empty() {
        return String::new();
    }
    let joined = missing.join(",");
    let needs_full = missing
        .iter()
        .all(|f| matches!(f.as_str(), "http" | "regex" | "sqlite" | "wasm" | "ai"));
    if needs_full {
        format!(
            "Missing optional feature(s) [{}] in this slim build. Install full binary (Windows: `$env:FLOW_VARIANT=\"full\"; irm .../install.ps1 | iex`, Unix: `curl .../install.sh | sh -s -- --full`) or rebuild with `--features {}`.",
            joined, joined
        )
    } else {
        format!(
            "Missing optional feature(s) [{}] in this build. Rebuild with: `cargo build --release --manifest-path flow-rs/Cargo.toml --features {}`.",
            joined, joined
        )
    }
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
#[derive(Debug)]
struct PinnedResolver {
    addrs: Vec<std::net::SocketAddr>,
}

#[cfg(feature = "http")]
impl ureq::unversioned::resolver::Resolver for PinnedResolver {
    fn resolve(
        &self,
        _uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let mut out = self.empty();
        for sa in self.addrs.iter().take(16) {
            out.push(*sa);
        }
        if out.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(out)
    }
}

#[cfg(feature = "http")]
fn url_origin(url: &str) -> Option<(String, String, u16)> {
    let (scheme_raw, rest) = url.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port: u16 = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = rest.split('/').next()?.split('?').next()?.split('#').next()?;
    let host_port = authority.rsplit('@').next()?;
    let (host, port) = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        let h = &host_port[1..end];
        let p = host_port[end + 1..]
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, ps)) = host_port.rsplit_once(':') {
        (h.to_ascii_lowercase(), ps.parse::<u16>().ok().unwrap_or(default_port))
    } else {
        (host_port.to_ascii_lowercase(), default_port)
    };
    Some((scheme, host, port))
}

#[cfg(feature = "http")]
fn is_sensitive_redirect_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
}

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
        .map(|v| v.clamp(100, 120_000))
        .unwrap_or(DEFAULT_HTTP_TIMEOUT_MS);

    let mut cur_url = start_url.to_string();
    let mut cur_method = method.to_ascii_uppercase();
    let mut cur_body = body;
    let mut cur_auth = extra_auth;
    let mut cur_headers = extra_headers.clone();
    let start_origin = url_origin(start_url);

    for _hop in 0..=5 {
        let (_host, _port, pinned_addrs) = match vm.policy.check_net_resolve_pinned_addrs(&cur_url) {
            Ok(v) => v,
            Err(msg) => return vm.make_err(msg),
        };
        // Strip sensitive credentials if a redirect crossed origins.
        if let (Some(ref orig), Some(ref now)) = (&start_origin, &url_origin(&cur_url)) {
            if now != orig {
                cur_auth = None;
                cur_headers.retain(|k, _| !is_sensitive_redirect_header(k));
            }
        }
        let has_ct_header = cur_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-type"));

        let cfg = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_millis(timeout_ms)))
            .build();
        let agent = ureq::Agent::with_parts(
            cfg,
            ureq::unversioned::transport::DefaultConnector::default(),
            PinnedResolver { addrs: pinned_addrs },
        );

        let resp_res = match cur_method.as_str() {
            "GET" => {
                let mut req = agent.get(&cur_url);
                if let Some(auth) = cur_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in &cur_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.call()
            }
            "DELETE" => {
                let mut req = agent.delete(&cur_url);
                if let Some(auth) = cur_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in &cur_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.call()
            }
            "HEAD" => {
                let mut req = agent.head(&cur_url);
                if let Some(auth) = cur_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in &cur_headers {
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
                if let Some(auth) = cur_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in &cur_headers {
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
                if let Some(auth) = cur_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in &cur_headers {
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
                if let Some(auth) = cur_auth {
                    req = req.header("Authorization", auth);
                }
                for (k, v) in &cur_headers {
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
            // Reject HTTPS -> HTTP scheme downgrades on redirect.
            if cur_url.len() >= 8
                && cur_url[..8].eq_ignore_ascii_case("https://")
                && next_url.len() >= 7
                && next_url[..7].eq_ignore_ascii_case("http://")
            {
                return vm.make_err("Redirect blocked — refusing HTTPS to HTTP scheme downgrade");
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
        let retry_after = resp
            .headers()
            .get("retry-after")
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
            m.insert("url".to_string(), Value::Str(cur_url));
            if !retry_after.is_empty() {
                m.insert("retry_after".to_string(), Value::Str(retry_after));
            }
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

/// Bounded, timeout-aware retrying HTTP fetch (`max_attempts` clamped to `1..=5`).
/// Retries only on `429`, `502`, `503`, `504`, or transient transport errors,
/// respecting numeric `Retry-After` (seconds, capped at 2s) or exponential backoff.
#[cfg(feature = "http")]
pub fn http_fetch_retry(
    vm: &FlowVM,
    method: &str,
    url: &str,
    headers: &std::collections::BTreeMap<String, String>,
    body: &str,
    max_attempts: i64,
) -> Value {
    use std::time::{Duration, Instant};

    let attempts = max_attempts.clamp(1, 5) as usize;
    let mut last_val = vm.make_err("http_fetch_retry: no attempts executed");

    for attempt in 1..=attempts {
        let val = http_fetch(vm, method, url, headers, body);
        let is_idempotent = matches!(
            method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "PUT" | "DELETE" | "OPTIONS"
        );
        let should_retry = match &val {
            Value::Variant { tag: 0, payload, .. } => {
                if let Value::Map(m) = payload.as_ref() {
                    let status = m.get("status").and_then(|v| match v {
                        Value::Str(s) => s.parse::<u16>().ok(),
                        _ => None,
                    });
                    if is_idempotent {
                        matches!(status, Some(429 | 502 | 503 | 504))
                    } else {
                        // Non-idempotent POST/PATCH: only retry explicit 429 rate-limit responses.
                        matches!(status, Some(429))
                    }
                } else {
                    false
                }
            }
            Value::Variant { tag: 1, payload, .. } => {
                // Only retry transport failures on idempotent methods; never retry policy/SSRF denials.
                if !is_idempotent {
                    false
                } else {
                    match payload.as_ref() {
                        Value::Str(msg) => {
                            !msg.contains("Permission denied")
                                && !msg.contains("Redirect blocked")
                                && !msg.contains("Unsupported URL scheme")
                                && !msg.contains("Invalid URL")
                        }
                        _ => false,
                    }
                }
            }
            _ => false,
        };
        if !should_retry || attempt == attempts {
            return val;
        }
        let mut backoff_ms: u64 = (100u64 << (attempt - 1)).min(2_000);
        if let Value::Variant { tag: 0, payload, .. } = &val {
            if let Value::Map(m) = payload.as_ref() {
                if let Some(Value::Str(ra)) = m.get("retry_after") {
                    if let Ok(secs) = ra.trim().parse::<u64>() {
                        backoff_ms = secs.saturating_mul(1000).min(2_000);
                    }
                }
            }
        }
        last_val = val;
        if let Some(dl) = vm.deadline {
            if Instant::now() + Duration::from_millis(backoff_ms) >= dl {
                return last_val;
            }
        }
        if backoff_ms > 0 {
            std::thread::sleep(Duration::from_millis(backoff_ms));
        }
    }
    last_val
}

#[cfg(not(feature = "http"))]
pub fn http_fetch_retry(
    vm: &FlowVM,
    _method: &str,
    url: &str,
    _headers: &std::collections::BTreeMap<String, String>,
    _body: &str,
    _max_attempts: i64,
) -> Value {
    if let Some(msg) = vm.policy.check_net(url) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'http' not enabled in this build. Rebuild with: cargo build --release --features http")
}

/// Bounded concurrent outbound HTTP GET fan-out (`max_concurrency` clamped to `1..=8`, max `32` URLs).
/// Preserves input ordering and routes every branch through DNS-pinned SSRF checks & redirect stripping.
#[cfg(feature = "http")]
pub fn http_batch(vm: &FlowVM, urls: &[String], max_concurrency: i64) -> Value {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    const MAX_BATCH_URLS: usize = 32;
    if urls.len() > MAX_BATCH_URLS {
        return vm.make_err(format!("http_batch supports at most {} URLs per call (got {})", MAX_BATCH_URLS, urls.len()));
    }
    if urls.is_empty() {
        return vm.make_ok(Value::List(Vec::new()));
    }
    let workers = (max_concurrency.clamp(1, 8) as usize).min(urls.len());
    let policy = vm.policy.clone();
    let deadline = vm.deadline;
    let next_idx = Mutex::new(0usize);
    let results: Mutex<Vec<Option<BTreeMap<String, String>>>> = Mutex::new(vec![None; urls.len()]);

    std::thread::scope(|s| {
        for _ in 0..workers {
            let p = policy.clone();
            let next_ref = &next_idx;
            let res_ref = &results;
            s.spawn(move || {
                let mut sink = std::io::sink();
                let mut branch_vm = FlowVM::new(p, &mut sink);
                branch_vm.deadline = deadline;
                let empty_hdrs = BTreeMap::new();
                loop {
                    let idx = {
                        let Ok(mut g) = next_ref.lock() else { break };
                        if *g >= urls.len() {
                            break;
                        }
                        let i = *g;
                        *g += 1;
                        i
                    };
                    let url = &urls[idx];
                    let mut entry = BTreeMap::new();
                    entry.insert("url".to_string(), url.clone());
                    if let Some(dl) = deadline {
                        if std::time::Instant::now() >= dl {
                            entry.insert("ok".to_string(), "false".to_string());
                            entry.insert("status".to_string(), "0".to_string());
                            entry.insert("body".to_string(), String::new());
                            entry.insert("content_type".to_string(), String::new());
                            entry.insert("error".to_string(), "Timeout exceeded before batch request started".to_string());
                            if let Ok(mut out) = res_ref.lock() {
                                out[idx] = Some(entry);
                            }
                            continue;
                        }
                    }
                    let val = http_fetch(&branch_vm, "GET", url, &empty_hdrs, "");
                    match val {
                        Value::Variant { tag: 0, payload, .. } => {
                            if let Value::Map(m) = *payload {
                                for (k, v) in m {
                                    entry.insert(k, v.format_flow());
                                }
                            }
                        }
                        Value::Variant { tag: 1, payload, .. } => {
                            entry.insert("ok".to_string(), "false".to_string());
                            entry.insert("status".to_string(), "0".to_string());
                            entry.insert("body".to_string(), String::new());
                            entry.insert("content_type".to_string(), String::new());
                            entry.insert("error".to_string(), payload.format_flow());
                        }
                        _ => {
                            entry.insert("ok".to_string(), "false".to_string());
                            entry.insert("status".to_string(), "0".to_string());
                            entry.insert("error".to_string(), "Unexpected batch result".to_string());
                        }
                    }
                    if let Ok(mut out) = res_ref.lock() {
                        out[idx] = Some(entry);
                    }
                }
            });
        }
    });

    let list: Vec<Value> = results
        .into_inner()
        .unwrap_or_default()
        .into_iter()
        .map(|opt| {
            let m = opt.unwrap_or_default();
            Value::Map(m.into_iter().map(|(k, v)| (k, Value::Str(v))).collect())
        })
        .collect();
    vm.make_ok(Value::List(list))
}

#[cfg(not(feature = "http"))]
pub fn http_batch(vm: &FlowVM, urls: &[String], _max_concurrency: i64) -> Value {
    for u in urls {
        if let Some(msg) = vm.policy.check_net(u) {
            return vm.make_err(msg);
        }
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
fn instantiate_wasm_sandbox(
    vm: &FlowVM,
    path: &str,
) -> Result<(wasmi::Store<wasmi::StoreLimits>, wasmi::Instance), String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Failed reading WASM module {:?}: {}", path, e))?;
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    let engine = wasmi::Engine::new(&config);
    let module = wasmi::Module::new(&engine, &bytes)
        .map_err(|e| format!("WASM compile error: {}", e))?;
    let limits = wasmi::StoreLimitsBuilder::new()
        .memory_size(vm.wasm_max_mem_bytes)
        .table_elements(10_000)
        .instances(1)
        .memories(1)
        .tables(2)
        .build();
    let mut store = wasmi::Store::new(&engine, limits);
    store.limiter(|lim| lim);
    store
        .set_fuel(vm.wasm_fuel)
        .map_err(|e| format!("WASM fuel error: {}", e))?;
    let linker = <wasmi::Linker<wasmi::StoreLimits>>::new(&engine);
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(|e| format!("WASM instantiate error: {}", e))?;
    Ok((store, instance))
}

#[cfg(feature = "wasm")]
pub fn wasm_call_i64(vm: &FlowVM, path: &str, func_name: &str, args: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    let (mut store, instance) = match instantiate_wasm_sandbox(vm, path) {
        Ok(pair) => pair,
        Err(msg) => return vm.make_err(msg),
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
    const MAX_WASM_STR_BYTES: usize = 4 * 1024 * 1024;
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    let (mut store, instance) = match instantiate_wasm_sandbox(vm, path) {
        Ok(pair) => pair,
        Err(msg) => return vm.make_err(msg),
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
    if out_len > MAX_WASM_STR_BYTES {
        return vm.make_err(format!("WASM output string ({} bytes) exceeds limit", out_len));
    }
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

/// Float ABI: invokes exported `<func>(f64...) -> f64|f32` inside the fuel- & memory-metered WASM sandbox.
#[cfg(feature = "wasm")]
pub fn wasm_call_f64(vm: &FlowVM, path: &str, func_name: &str, args: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    let (mut store, instance) = match instantiate_wasm_sandbox(vm, path) {
        Ok(pair) => pair,
        Err(msg) => return vm.make_err(msg),
    };
    let func = match instance.get_func(&store, func_name) {
        Some(f) => f,
        None => return vm.make_err(format!("WASM export not found: {:?}", func_name)),
    };
    let params: Vec<wasmi::Val> = args
        .iter()
        .map(|v| match v {
            Value::Float(f) => wasmi::Val::F64((*f).into()),
            Value::Int(i) => wasmi::Val::F64((*i as f64).into()),
            _ => wasmi::Val::F64(0.0f64.into()),
        })
        .collect();
    let mut results = vec![wasmi::Val::F64(0.0f64.into())];
    if let Err(e) = func.call(&mut store, &params, &mut results) {
        return vm.make_err(format!("WASM execution error: {}", e));
    }
    match results.first() {
        Some(wasmi::Val::F64(f)) => vm.make_ok(Value::Float(f.to_float())),
        Some(wasmi::Val::F32(f)) => vm.make_ok(Value::Float(f.to_float() as f64)),
        other => vm.make_err(format!("Unexpected WASM return value (expected f64/f32): {:?}", other)),
    }
}

#[cfg(not(feature = "wasm"))]
pub fn wasm_call_f64(vm: &FlowVM, path: &str, _func_name: &str, _args: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'wasm' not enabled in this build. Rebuild with: cargo build --release --features wasm")
}

/// Linear-memory `List<Float>` ABI: module exports `memory`, optional `alloc(byte_len: i32) -> i32`,
/// and `<func>(ptr: i32, count: i32) -> i64` packing `(out_ptr << 32) | out_count` of little-endian `f64`s.
#[cfg(feature = "wasm")]
pub fn wasm_call_f64_list(vm: &FlowVM, path: &str, func_name: &str, input: &[Value]) -> Value {
    const MAX_WASM_F64_COUNT: usize = 512 * 1024; // 4 MiB
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    if input.len() > MAX_WASM_F64_COUNT {
        return vm.make_err(format!("WASM float list exceeds {} element limit", MAX_WASM_F64_COUNT));
    }
    let mut in_bytes = Vec::with_capacity(input.len() * 8);
    for v in input {
        let f = match v {
            Value::Float(x) => *x,
            Value::Int(i) => *i as f64,
            _ => return vm.make_err("wasm_call_f64_list expects List<Float>"),
        };
        in_bytes.extend_from_slice(&f.to_le_bytes());
    }
    let (mut store, instance) = match instantiate_wasm_sandbox(vm, path) {
        Ok(pair) => pair,
        Err(msg) => return vm.make_err(msg),
    };
    let Some(memory) = instance.get_memory(&store, "memory") else {
        return vm.make_err("WASM module must export linear 'memory'");
    };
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
    if let Err(e) = memory.write(&mut store, in_ptr as usize, &in_bytes) {
        return vm.make_err(format!("WASM memory write out of bounds: {}", e));
    }
    let func = match instance.get_typed_func::<(i32, i32), i64>(&store, func_name) {
        Ok(f) => f,
        Err(e) => return vm.make_err(format!("WASM export {:?} must have signature (i32, i32) -> i64: {}", func_name, e)),
    };
    let packed = match func.call(&mut store, (in_ptr, input.len() as i32)) {
        Ok(v) => v as u64,
        Err(e) => return vm.make_err(format!("WASM execution error: {}", e)),
    };
    let out_ptr = (packed >> 32) as usize;
    let out_count = (packed & 0xffff_ffff) as usize;
    if out_count > MAX_WASM_F64_COUNT {
        return vm.make_err(format!("WASM output float count {} exceeds limit", out_count));
    }
    let Some(byte_len) = out_count.checked_mul(8) else {
        return vm.make_err("WASM output float byte length overflow");
    };
    let mut out_buf = vec![0u8; byte_len];
    if let Err(e) = memory.read(&store, out_ptr, &mut out_buf) {
        return vm.make_err(format!("WASM memory read out of bounds: {}", e));
    }
    let out_vals: Vec<Value> = out_buf
        .chunks_exact(8)
        .map(|c| Value::Float(f64::from_le_bytes(c.try_into().unwrap())))
        .collect();
    vm.make_ok(Value::List(out_vals))
}

#[cfg(not(feature = "wasm"))]
pub fn wasm_call_f64_list(vm: &FlowVM, path: &str, _func_name: &str, _input: &[Value]) -> Value {
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    vm.make_err("Feature 'wasm' not enabled in this build. Rebuild with: cargo build --release --features wasm")
}

/// Linear-memory binary bytes ABI (`List<Int>` with values `0..=255`).
/// Module exports `memory`, optional `alloc(len: i32) -> i32`, and `<func>(ptr: i32, len: i32) -> i64`
/// packing `(out_ptr << 32) | out_len`. (Records compose via `wasm_call_str` + `json_stringify`.)
#[cfg(feature = "wasm")]
pub fn wasm_call_bytes(vm: &FlowVM, path: &str, func_name: &str, input: &[Value]) -> Value {
    const MAX_WASM_BYTES: usize = 4 * 1024 * 1024;
    if let Some(msg) = vm.policy.check_wasm(path) {
        return vm.make_err(msg);
    }
    if input.len() > MAX_WASM_BYTES {
        return vm.make_err(format!("WASM byte buffer exceeds {} byte limit", MAX_WASM_BYTES));
    }
    let mut in_bytes = Vec::with_capacity(input.len());
    for v in input {
        match v {
            Value::Int(b) if (0..=255).contains(b) => in_bytes.push(*b as u8),
            _ => return vm.make_err("wasm_call_bytes expects List<Int> with values in 0..=255"),
        }
    }
    let (mut store, instance) = match instantiate_wasm_sandbox(vm, path) {
        Ok(pair) => pair,
        Err(msg) => return vm.make_err(msg),
    };
    let Some(memory) = instance.get_memory(&store, "memory") else {
        return vm.make_err("WASM module must export linear 'memory'");
    };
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
    if let Err(e) = memory.write(&mut store, in_ptr as usize, &in_bytes) {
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
    if out_len > MAX_WASM_BYTES {
        return vm.make_err(format!("WASM output buffer ({} bytes) exceeds limit", out_len));
    }
    let mut out_buf = vec![0u8; out_len];
    if let Err(e) = memory.read(&store, out_ptr, &mut out_buf) {
        return vm.make_err(format!("WASM memory read out of bounds: {}", e));
    }
    vm.make_ok(Value::List(out_buf.into_iter().map(|b| Value::Int(b as i64)).collect()))
}

#[cfg(not(feature = "wasm"))]
pub fn wasm_call_bytes(vm: &FlowVM, path: &str, _func_name: &str, _input: &[Value]) -> Value {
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

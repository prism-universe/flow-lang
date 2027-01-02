//! Zero-dependency hardened HTTP/1.1 server (`flow serve`).
//!
//! Architecture:
//! - Pure `std::net::TcpListener` (zero external Cargo dependencies; designed to sit behind TLS proxy).
//! - Verifies FLB2 SHA-256 + bytecode once at startup (`extract_verified_flb`) and shares only immutable
//!   verified payload bytes across a bounded worker pool. Each request decodes into a fresh `FlowVM`
//!   so there is zero `Rc` sharing, zero `Mutex` contention on VM state, and zero cross-request leaks.
//! - Protocol & DoS hardening:
//!   - Strict RFC 9110 request-line, version (`HTTP/1.0`/`1.1`), header name (`tchar`), and target checks
//!   - Smuggling defenses: rejects duplicate `Content-Length` / `Host`, rejects `TE` + `CL` together
//!   - Bounded `Transfer-Encoding: chunked` request body decoding (strict `max_body_bytes` cap)
//!   - Overall wall-clock deadlines for headers AND full body (defends Slowloris header + body trickle)
//!   - Bounded worker pool + queue (fails fast with `503` + `Retry-After: 1` instead of thread thrashing)
//!   - Bounded per-IP token-bucket rate limiter (`429` + `Retry-After: 1`, stale eviction caps memory)
//!   - Bounded HTTP/1.1 keep-alive (up to 64 requests/conn)
//!   - CRLF/NUL response header stripping, `X-Content-Type-Options: nosniff` default, `HEAD`/`204`/`304` rules
//!   - `/healthz` (JSON) & `/metrics` (Prometheus text exposition) endpoints
//!   - Structured JSON access logs + automatic failure sidecars (`<id>.trace.json` + redacted `<id>.req.json`)

#[cfg(not(target_arch = "wasm32"))]
use std::collections::{BTreeMap, HashMap};
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::net::{IpAddr, TcpListener, TcpStream};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{mpsc, Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};

#[cfg(not(target_arch = "wasm32"))]
use crate::capabilities::CapabilityPolicy;
#[cfg(not(target_arch = "wasm32"))]
use crate::error::{json_escape, SourceSpan};
#[cfg(not(target_arch = "wasm32"))]
use crate::flb::{decode_flb_payload, extract_verified_flb};
#[cfg(not(target_arch = "wasm32"))]
use crate::stdlib::sha256_hex;
#[cfg(not(target_arch = "wasm32"))]
use crate::stdlib_pure::{format_iso8601, is_secret_key, uuid_v4};
#[cfg(not(target_arch = "wasm32"))]
use crate::trace::TraceRecorder;
#[cfg(not(target_arch = "wasm32"))]
use crate::vm::{FlowVM, RecordData, Value};

#[cfg(not(target_arch = "wasm32"))]
const MAX_REQ_LINE_BYTES: usize = 8 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const MAX_HEADER_COUNT: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
const MAX_HEADER_BYTES: usize = 32 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const MAX_KEEPALIVE_REQS: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
const MAX_RATE_LIMIT_IPS: usize = 10_000;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub host: String,
    pub port: u16,
    pub max_conns: usize,
    pub workers: usize,
    pub max_body_bytes: usize,
    pub header_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub rate_limit_rps: Option<u32>,
    pub keep_alive: bool,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub max_steps: Option<u64>,
    pub max_mem_mb: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub policy: CapabilityPolicy,
    pub record_failures_dir: Option<String>,
    pub access_logs: bool,
    pub handler_name: String,
    pub ws_handler_name: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
struct ServerMetrics {
    requests: AtomicU64,
    errors: AtomicU64,
    rate_limited: AtomicU64,
    status_2xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    fuel_total: AtomicU64,
    active: AtomicUsize,
    active_ws: AtomicUsize,
}

#[cfg(not(target_arch = "wasm32"))]
struct TokenBucket {
    tokens: f64,
    last: Instant,
}

#[cfg(not(target_arch = "wasm32"))]
struct RateLimiter {
    rps: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RateLimiter {
    fn new(rps: u32) -> Self {
        let r = (rps.max(1)) as f64;
        Self {
            rps: r,
            burst: (r * 2.0).max(2.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        if map.len() >= MAX_RATE_LIMIT_IPS && !map.contains_key(&ip) {
            let stale_after = Duration::from_secs(60);
            map.retain(|_, b| now.duration_since(b.last) < stale_after);
            if map.len() >= MAX_RATE_LIMIT_IPS {
                // Hard memory cap: drop oldest-seen entry if still full under spoofed-IP flood.
                if let Some(evict_ip) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last)
                    .map(|(k, _)| *k)
                {
                    map.remove(&evict_ip);
                }
            }
        }
        let bucket = map.entry(ip).or_insert(TokenBucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rps).min(self.burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct ParsedHttpReq {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    body: String,
    keep_alive: bool,
}

#[cfg(not(target_arch = "wasm32"))]
fn sanitize_header_token(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

#[cfg(not(target_arch = "wasm32"))]
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

#[cfg(not(target_arch = "wasm32"))]
fn has_ctl_chars(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

#[cfg(not(target_arch = "wasm32"))]
fn status_reason(status: i64) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "OK",
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn record_status_metric(metrics: &ServerMetrics, status: i64) {
    match status {
        200..=299 => {
            metrics.status_2xx.fetch_add(1, Ordering::Relaxed);
        }
        400..=499 => {
            metrics.status_4xx.fetch_add(1, Ordering::Relaxed);
        }
        500..=599 => {
            metrics.status_5xx.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum ConnStream {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

#[cfg(not(target_arch = "wasm32"))]
impl ConnStream {
    fn set_read_timeout(&self, dur: Option<Duration>) {
        match self {
            ConnStream::Plain(s) => {
                let _ = s.set_read_timeout(dur);
            }
            #[cfg(feature = "tls")]
            ConnStream::Tls(s) => {
                let _ = s.sock.set_read_timeout(dur);
            }
        }
    }

    fn set_write_timeout(&self, dur: Option<Duration>) {
        match self {
            ConnStream::Plain(s) => {
                let _ = s.set_write_timeout(dur);
            }
            #[cfg(feature = "tls")]
            ConnStream::Tls(s) => {
                let _ = s.sock.set_write_timeout(dur);
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Read for ConnStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            ConnStream::Plain(s) => s.read(buf),
            #[cfg(feature = "tls")]
            ConnStream::Tls(s) => s.read(buf),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Write for ConnStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            ConnStream::Plain(s) => s.write(buf),
            #[cfg(feature = "tls")]
            ConnStream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            ConnStream::Plain(s) => s.flush(),
            #[cfg(feature = "tls")]
            ConnStream::Tls(s) => s.flush(),
        }
    }
}

#[cfg(feature = "tls")]
fn load_tls_config(cert_path: &str, key_path: &str) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("Failed opening TLS cert {:?}: {}", cert_path, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed parsing TLS cert {:?}: {}", cert_path, e))?;
    if certs.is_empty() {
        return Err(format!("No certificates found in {:?}", cert_path));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("Failed loading TLS private key {:?}: {}", key_path, e))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed configuring TLS protocol versions: {}", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("Invalid TLS cert/key configuration: {}", e))?;
    Ok(Arc::new(cfg))
}

#[cfg(not(target_arch = "wasm32"))]
fn write_http_response<W: Write>(
    stream: &mut W,
    status: i64,
    headers: &BTreeMap<String, String>,
    body: &str,
    request_id: &str,
    is_head: bool,
    keep_alive: bool,
) {
    let reason = status_reason(status);
    let suppress_body_and_len = matches!(status, 204 | 304);
    let mut head = format!("HTTP/1.1 {} {}\r\n", status, reason);
    let mut has_ct = false;
    let mut has_nosniff = false;
    for (k, v) in headers {
        let ks = sanitize_header_token(k);
        let vs = sanitize_header_token(v);
        if ks.is_empty()
            || ks.eq_ignore_ascii_case("content-length")
            || ks.eq_ignore_ascii_case("connection")
            || ks.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if ks.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        } else if ks.eq_ignore_ascii_case("x-content-type-options") {
            has_nosniff = true;
        }
        head.push_str(&format!("{}: {}\r\n", ks, vs));
    }
    if !has_ct && !suppress_body_and_len {
        head.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    }
    if !has_nosniff {
        head.push_str("X-Content-Type-Options: nosniff\r\n");
    }
    head.push_str(&format!(
        "X-Request-Id: {}\r\n",
        sanitize_header_token(request_id)
    ));
    if !suppress_body_and_len {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if keep_alive {
        head.push_str("Connection: keep-alive\r\n\r\n");
    } else {
        head.push_str("Connection: close\r\n\r\n");
    }
    let _ = stream.write_all(head.as_bytes());
    if !is_head && !suppress_body_and_len {
        let _ = stream.write_all(body.as_bytes());
    }
    let _ = stream.flush();
}

#[cfg(not(target_arch = "wasm32"))]
fn set_deadline_timeout(stream: &ConnStream, deadline: Instant) -> Result<(), (i64, &'static str)> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err((408, "Request timeout"));
    }
    stream.set_read_timeout(Some(rem));
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn read_bounded_line(
    reader: &mut BufReader<ConnStream>,
    limit: usize,
    deadline: Instant,
) -> Result<String, (i64, &'static str)> {
    let mut buf = Vec::new();
    let mut read_total = 0usize;
    loop {
        set_deadline_timeout(reader.get_ref(), deadline)?;
        let avail = reader
            .fill_buf()
            .map_err(|_| (408, "Request timeout or read error"))?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if read_total + pos + 1 > limit {
                return Err((400, "Request line or header too large"));
            }
            buf.extend_from_slice(&avail[..=pos]);
            reader.consume(pos + 1);
            break;
        } else {
            let take = avail.len();
            if read_total + take > limit {
                return Err((400, "Request line or header too large"));
            }
            buf.extend_from_slice(avail);
            reader.consume(take);
            read_total += take;
        }
    }
    String::from_utf8(buf).map_err(|_| (400, "Invalid UTF-8 in HTTP headers"))
}

#[cfg(not(target_arch = "wasm32"))]
fn read_exact_deadline(
    reader: &mut BufReader<ConnStream>,
    out: &mut [u8],
    deadline: Instant,
) -> Result<(), (i64, &'static str)> {
    let mut done = 0usize;
    while done < out.len() {
        set_deadline_timeout(reader.get_ref(), deadline)?;
        match reader.read(&mut out[done..]) {
            Ok(0) => return Err((408, "Incomplete HTTP request body")),
            Ok(n) => done += n,
            Err(_) => return Err((408, "Request body timeout or read error")),
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn read_chunked_body(
    reader: &mut BufReader<ConnStream>,
    max_body_bytes: usize,
    deadline: Instant,
    initial_hdr_count: usize,
    initial_hdr_bytes: usize,
) -> Result<Vec<u8>, (i64, &'static str)> {
    let mut body = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, MAX_REQ_LINE_BYTES, deadline)?;
        if size_line.is_empty() {
            return Err((400, "Unexpected EOF in chunked body"));
        }
        let trimmed = size_line.trim_end_matches(&['\r', '\n'][..]);
        let hex_part = trimmed.split(';').next().unwrap_or("").trim();
        let chunk_size =
            usize::from_str_radix(hex_part, 16).map_err(|_| (400, "Invalid chunk size"))?;
        if chunk_size == 0 {
            break;
        }
        let new_len = body
            .len()
            .checked_add(chunk_size)
            .ok_or((413, "Chunked request body overflow"))?;
        if new_len > max_body_bytes {
            return Err((413, "Request body exceeds max_body_bytes limit"));
        }
        let start = body.len();
        body.resize(new_len, 0);
        read_exact_deadline(reader, &mut body[start..new_len], deadline)?;
        // Expect trailing CRLF after each chunk.
        let mut crlf = [0u8; 2];
        read_exact_deadline(reader, &mut crlf, deadline)?;
        if &crlf != b"\r\n" {
            return Err((400, "Malformed chunk terminator"));
        }
    }
    // Consume optional trailer headers cleanly with shared limits.
    let mut hdr_count = initial_hdr_count;
    let mut hdr_bytes = initial_hdr_bytes;
    loop {
        let line = read_bounded_line(reader, MAX_HEADER_BYTES, deadline)?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        hdr_count += 1;
        hdr_bytes += trimmed.len();
        if hdr_count > MAX_HEADER_COUNT || hdr_bytes > MAX_HEADER_BYTES {
            return Err((400, "Too many or oversized HTTP trailer headers"));
        }
    }
    Ok(body)
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_http_request(
    reader: &mut BufReader<ConnStream>,
    cfg: &ServeConfig,
    is_keepalive_subsequent: bool,
) -> Result<Option<ParsedHttpReq>, (i64, &'static str)> {
    let header_deadline = Instant::now() + Duration::from_millis(cfg.header_timeout_ms.max(100));
    reader
        .get_ref()
        .set_write_timeout(Some(Duration::from_millis(cfg.header_timeout_ms.max(100))));

    let req_line = match read_bounded_line(reader, MAX_REQ_LINE_BYTES, header_deadline) {
        Ok(l) => l,
        Err((408, _)) if is_keepalive_subsequent => return Ok(None),
        Err(e) => return Err(e),
    };
    if req_line.is_empty() {
        return if is_keepalive_subsequent {
            Ok(None)
        } else {
            Err((400, "Empty HTTP request"))
        };
    }
    let req_line_trim = req_line.trim_end_matches(&['\r', '\n'][..]);
    if req_line_trim.is_empty() {
        return Err((400, "Empty HTTP request line"));
    }
    let mut parts = req_line_trim.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase()))
        .ok_or((400, "Invalid HTTP method"))?
        .to_string();
    let target = parts.next().ok_or((400, "Missing HTTP target"))?;
    let version = parts.next().ok_or((400, "Missing HTTP version"))?;
    if parts.next().is_some() {
        return Err((400, "Malformed HTTP request line"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((505, "HTTP version not supported"));
    }
    if !target.starts_with('/') || target.contains("%00") || has_ctl_chars(target) {
        return Err((400, "Invalid request target"));
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut total_hdr_bytes = 0usize;
    let mut hdr_count = 0usize;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut has_host = false;

    loop {
        let line = read_bounded_line(reader, MAX_HEADER_BYTES, header_deadline)?;
        if line.is_empty() {
            return Err((400, "Unexpected EOF in HTTP headers"));
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        hdr_count += 1;
        total_hdr_bytes += trimmed.len();
        if hdr_count > MAX_HEADER_COUNT || total_hdr_bytes > MAX_HEADER_BYTES {
            return Err((400, "Too many or oversized HTTP headers"));
        }
        let Some((raw_k, raw_v)) = trimmed.split_once(':') else {
            return Err((400, "Malformed HTTP header"));
        };
        if raw_k.contains(' ') || raw_k.contains('\t') {
            return Err((400, "Whitespace before colon in HTTP header name"));
        }
        let key = raw_k.to_ascii_lowercase();
        if !is_valid_header_name(&key) {
            return Err((400, "Invalid HTTP header name"));
        }
        let val = raw_v.trim().to_string();
        if has_ctl_chars(&val) {
            return Err((400, "Control character in HTTP header value"));
        }
        if key == "host" {
            if has_host {
                return Err((400, "Duplicate Host header"));
            }
            has_host = true;
        } else if key == "content-length" {
            if content_length.is_some() {
                return Err((400, "Duplicate Content-Length header"));
            }
            let cl = val
                .parse::<usize>()
                .map_err(|_| (400, "Invalid Content-Length"))?;
            if cl > cfg.max_body_bytes {
                return Err((413, "Request body exceeds max_body_bytes limit"));
            }
            content_length = Some(cl);
        } else if key == "transfer-encoding" {
            let te_low = val.to_ascii_lowercase();
            if te_low == "chunked" {
                is_chunked = true;
            } else {
                return Err((400, "Unsupported Transfer-Encoding"));
            }
        }
        if let Some(existing) = headers.get_mut(&key) {
            if key == "cookie" {
                existing.push_str("; ");
            } else {
                existing.push_str(", ");
            }
            existing.push_str(&val);
        } else {
            headers.insert(key, val);
        }
    }

    if version == "HTTP/1.1" && !has_host {
        return Err((400, "Missing Host header in HTTP/1.1 request"));
    }
    if is_chunked && content_length.is_some() {
        return Err((
            400,
            "Conflicting Transfer-Encoding and Content-Length headers",
        ));
    }

    let body_deadline = Instant::now() + Duration::from_millis(cfg.body_timeout_ms.max(100));
    let raw_body = if is_chunked {
        read_chunked_body(reader, cfg.max_body_bytes, body_deadline, hdr_count, total_hdr_bytes)?
    } else if let Some(cl) = content_length {
        if cl > 0 {
            let mut buf = vec![0u8; cl];
            read_exact_deadline(reader, &mut buf, body_deadline)?;
            buf
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let body = String::from_utf8(raw_body).map_err(|_| (400, "Request body is not valid UTF-8"))?;

    let conn_hdr = headers
        .get("connection")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let keep_alive = if !cfg.keep_alive {
        false
    } else if version == "HTTP/1.1" {
        !conn_hdr.contains("close")
    } else {
        conn_hdr.contains("keep-alive")
    };

    Ok(Some(ParsedHttpReq {
        method,
        path,
        query,
        headers,
        body,
        keep_alive,
    }))
}

#[cfg(not(target_arch = "wasm32"))]
fn redact_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    query
        .split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                if is_secret_key(k) {
                    format!("{}=[REDACTED]", k)
                } else {
                    format!("{}={}", k, v)
                }
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(not(target_arch = "wasm32"))]
fn write_failure_request_sidecar(
    dir: &str,
    safe_id: &str,
    req: &ParsedHttpReq,
    status: i64,
    fuel: u64,
    err_note: Option<&str>,
) {
    let mut hdr_json = String::from("{");
    let mut first = true;
    for (k, v) in &req.headers {
        if !first {
            hdr_json.push(',');
        }
        first = false;
        let out_v = if is_secret_key(k) {
            "[REDACTED]"
        } else {
            v.as_str()
        };
        hdr_json.push_str(&format!("{}:{}", json_escape(k), json_escape(out_v)));
    }
    hdr_json.push('}');
    let body_sha = sha256_hex(req.body.as_bytes());
    let sidecar = format!(
        "{{\"schema_version\":1,\"request_id\":{},\"method\":{},\"path\":{},\"query\":{},\"headers\":{},\"body_bytes\":{},\"body_sha256\":{},\"status\":{},\"fuel\":{},\"error\":{}}}",
        json_escape(safe_id),
        json_escape(&req.method),
        json_escape(&req.path),
        json_escape(&redact_query(&req.query)),
        hdr_json,
        req.body.len(),
        json_escape(&body_sha),
        status,
        fuel,
        err_note.map(json_escape).unwrap_or_else(|| "null".to_string()),
    );
    let _ = fs::write(
        Path::new(dir).join(format!("{}.req.json", safe_id)),
        sidecar,
    );
}

#[cfg(not(target_arch = "wasm32"))]
fn emit_access_log(
    req_id: &str,
    method: &str,
    path: &str,
    status: i64,
    fuel: u64,
    duration_ms: u128,
    err_note: Option<&str>,
) {
    let ts = format_iso8601(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0),
    );
    let mut line = format!(
        "{{\"ts\":{},\"request_id\":{},\"method\":{},\"path\":{},\"status\":{},\"fuel\":{},\"duration_ms\":{}",
        json_escape(&ts),
        json_escape(req_id),
        json_escape(method),
        json_escape(path),
        status,
        fuel,
        duration_ms
    );
    if let Some(e) = err_note {
        line.push_str(",\"error\":");
        line.push_str(&json_escape(e));
    }
    line.push('}');
    eprintln!("{}", line);
}

#[cfg(not(target_arch = "wasm32"))]
fn next_req_id() -> String {
    uuid_v4().unwrap_or_else(|_| {
        format!(
            "req-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn format_prometheus_metrics(metrics: &ServerMetrics) -> String {
    format!(
        "# HELP flow_http_requests_total Total handler requests served\n\
# TYPE flow_http_requests_total counter\n\
flow_http_requests_total {}\n\
# HELP flow_http_errors_total Total HTTP errors (4xx/5xx/VM errors)\n\
# TYPE flow_http_errors_total counter\n\
flow_http_errors_total {}\n\
# HELP flow_http_rate_limited_total Total requests rejected by rate limiter (429)\n\
# TYPE flow_http_rate_limited_total counter\n\
flow_http_rate_limited_total {}\n\
# HELP flow_http_active_connections Currently active TCP connections\n\
# TYPE flow_http_active_connections gauge\n\
flow_http_active_connections {}\n\
# HELP flow_http_status_total Responses by HTTP status class\n\
# TYPE flow_http_status_total counter\n\
flow_http_status_total{{class=\"2xx\"}} {}\n\
flow_http_status_total{{class=\"4xx\"}} {}\n\
flow_http_status_total{{class=\"5xx\"}} {}\n\
# HELP flow_http_fuel_total Cumulative VM fuel instructions executed\n\
# TYPE flow_http_fuel_total counter\n\
flow_http_fuel_total {}\n",
        metrics.requests.load(Ordering::Relaxed),
        metrics.errors.load(Ordering::Relaxed),
        metrics.rate_limited.load(Ordering::Relaxed),
        metrics.active.load(Ordering::Relaxed),
        metrics.status_2xx.load(Ordering::Relaxed),
        metrics.status_4xx.load(Ordering::Relaxed),
        metrics.status_5xx.load(Ordering::Relaxed),
        metrics.fuel_total.load(Ordering::Relaxed),
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn handle_connection(
    stream: ConnStream,
    peer_ip: Option<IpAddr>,
    verified_payload: &[u8],
    result_type_id: u16,
    req_type_id: u32,
    cfg: &ServeConfig,
    metrics: &ServerMetrics,
    limiter: Option<&RateLimiter>,
) {
    let mut reader = BufReader::new(stream);

    for req_idx in 0..MAX_KEEPALIVE_REQS {
        let start = Instant::now();
        let default_id = next_req_id();
        let req = match parse_http_request(&mut reader, cfg, req_idx > 0) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err((code, msg)) => {
                metrics.errors.fetch_add(1, Ordering::Relaxed);
                record_status_metric(metrics, code);
                write_http_response(
                    reader.get_mut(),
                    code,
                    &BTreeMap::new(),
                    msg,
                    &default_id,
                    false,
                    false,
                );
                if cfg.access_logs {
                    emit_access_log(
                        &default_id,
                        "?",
                        "?",
                        code,
                        0,
                        start.elapsed().as_millis(),
                        Some(msg),
                    );
                }
                return;
            }
        };

        let is_head = req.method == "HEAD";
        let can_keep_alive = req.keep_alive && (req_idx + 1 < MAX_KEEPALIVE_REQS);
        let req_id = req
            .headers
            .get("x-request-id")
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .map(|s| sanitize_header_token(s))
            .unwrap_or(default_id);

        // RFC 6455 WebSocket upgrade when `--ws-fn=<name>` is configured.
        if let Some(ref ws_fn) = cfg.ws_handler_name {
            if req.headers.get("upgrade").map(|s| s.eq_ignore_ascii_case("websocket")).unwrap_or(false) {
                let max_ws = (cfg.max_conns.clamp(1, 256) / 2).clamp(1, 8);
                if metrics.active_ws.load(Ordering::Relaxed) >= max_ws {
                    metrics.errors.fetch_add(1, Ordering::Relaxed);
                    record_status_metric(metrics, 503);
                    let mut h = BTreeMap::new();
                    h.insert("Retry-After".to_string(), "1".to_string());
                    write_http_response(reader.get_mut(), 503, &h, "WebSocket capacity reached", &req_id, false, false);
                    return;
                }
                match crate::ws::validate_ws_upgrade_headers(&req.method, &req.headers) {
                    Ok(accept_key) => {
                        let resp = crate::ws::build_ws_upgrade_response(&accept_key, &req_id);
                        let _ = reader.get_mut().write_all(resp.as_bytes());
                        let _ = reader.get_mut().flush();
                        metrics.active_ws.fetch_add(1, Ordering::Relaxed);
                        handle_ws_session(
                            &mut reader,
                            peer_ip,
                            verified_payload,
                            result_type_id,
                            ws_fn,
                            &req.path,
                            &req_id,
                            cfg,
                            metrics,
                            limiter,
                        );
                        metrics.active_ws.fetch_sub(1, Ordering::Relaxed);
                        return;
                    }
                    Err(msg) => {
                        metrics.errors.fetch_add(1, Ordering::Relaxed);
                        record_status_metric(metrics, 400);
                        write_http_response(reader.get_mut(), 400, &BTreeMap::new(), msg, &req_id, false, false);
                        return;
                    }
                }
            }
        }

        // Built-in liveness/metrics endpoints (never consume VM fuel).
        if (req.method == "GET" || is_head) && req.path == "/healthz" {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "application/json".to_string());
            let body = format!(
                "{{\"ok\":true,\"requests\":{},\"errors\":{},\"rate_limited\":{},\"active\":{}}}",
                metrics.requests.load(Ordering::Relaxed),
                metrics.errors.load(Ordering::Relaxed),
                metrics.rate_limited.load(Ordering::Relaxed),
                metrics.active.load(Ordering::Relaxed),
            );
            write_http_response(reader.get_mut(), 200, &h, &body, &req_id, is_head, can_keep_alive);
            if !can_keep_alive {
                return;
            }
            continue;
        }
        if (req.method == "GET" || is_head) && req.path == "/metrics" {
            let mut h = BTreeMap::new();
            h.insert(
                "content-type".to_string(),
                "text/plain; version=0.0.4; charset=utf-8".to_string(),
            );
            let body = format_prometheus_metrics(metrics);
            write_http_response(reader.get_mut(), 200, &h, &body, &req_id, is_head, can_keep_alive);
            if !can_keep_alive {
                return;
            }
            continue;
        }

        // Per-IP token-bucket rate limiter.
        if let (Some(lim), Some(ip)) = (limiter, peer_ip) {
            if !lim.allow(ip) {
                metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                metrics.errors.fetch_add(1, Ordering::Relaxed);
                record_status_metric(metrics, 429);
                let mut h = BTreeMap::new();
                h.insert("Retry-After".to_string(), "1".to_string());
                write_http_response(
                    reader.get_mut(),
                    429,
                    &h,
                    "Too Many Requests\n",
                    &req_id,
                    is_head,
                    false,
                );
                if cfg.access_logs {
                    emit_access_log(
                        &req_id,
                        &req.method,
                        &req.path,
                        429,
                        0,
                        start.elapsed().as_millis(),
                        Some("rate limited"),
                    );
                }
                return;
            }
        }

        metrics.requests.fetch_add(1, Ordering::Relaxed);
        let Ok(module) = decode_flb_payload(verified_payload) else {
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            record_status_metric(metrics, 500);
            write_http_response(
                reader.get_mut(),
                500,
                &BTreeMap::new(),
                "Internal FLB decode error",
                &req_id,
                is_head,
                false,
            );
            return;
        };

        let mut sink = std::io::sink();
        let mut vm = FlowVM::new(cfg.policy.clone(), &mut sink);
        vm.result_type_id = result_type_id;
        if let Some(steps) = cfg.max_steps {
            vm.set_max_steps(steps);
        }
        if let Some(mb) = cfg.max_mem_mb {
            vm.set_max_mem_mb(mb);
        }
        if let Some(ms) = cfg.timeout_ms {
            vm.set_timeout_ms(ms);
        }
        if cfg.record_failures_dir.is_some() {
            vm.recorder = Some(TraceRecorder::new());
        }

        let run_res = (|| -> Result<(i64, BTreeMap<String, String>, String), String> {
            vm.run(&module)
                .map_err(|e| format!("[{}] {}", e.code, e.message))?;
            let fn_slot = module
                .global_names
                .iter()
                .position(|n| n == &cfg.handler_name)
                .ok_or_else(|| format!("Handler function '{}' not found", cfg.handler_name))?;
            let callee = vm
                .get_global(fn_slot)
                .cloned()
                .ok_or_else(|| format!("Handler '{}' is uninitialized", cfg.handler_name))?;

            let hdr_map: BTreeMap<String, Value> = req
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
                .collect();
            // Canonical alphabetical field order for HttpReq:
            // body, headers, method, path, query, request_id
            let req_val = Value::Record(Box::new(RecordData {
                type_id: req_type_id,
                type_name: std::rc::Rc::from("HttpReq"),
                field_names: std::rc::Rc::from(vec![
                    "body".to_string(),
                    "headers".to_string(),
                    "method".to_string(),
                    "path".to_string(),
                    "query".to_string(),
                    "request_id".to_string(),
                ]),
                fields: vec![
                    Value::Str(req.body.clone()),
                    Value::Map(hdr_map),
                    Value::Str(req.method.clone()),
                    Value::Str(req.path.clone()),
                    Value::Str(req.query.clone()),
                    Value::Str(req_id.clone()),
                ],
            }));
            let span = SourceSpan {
                file: "<http_serve>".to_string(),
                line: 1,
                col: 1,
                end_line: 1,
                end_col: 1,
            };
            let resp_val = vm
                .call_value(callee, vec![req_val], &span)
                .map_err(|e| format!("[{}] {}", e.code, e.message))?;

            let Value::Record(r) = resp_val else {
                return Err("Handler must return HttpResp record".to_string());
            };
            let mut status = 200i64;
            let mut resp_hdrs = BTreeMap::new();
            let mut resp_body = String::new();
            for (fname, fval) in r.field_names.iter().zip(r.fields.iter()) {
                match (fname.as_str(), fval) {
                    ("status", Value::Int(i)) => status = *i,
                    ("body", Value::Str(s)) => resp_body = s.clone(),
                    ("headers", Value::Map(m)) => {
                        for (hk, hv) in m {
                            if let Value::Str(hs) = hv {
                                resp_hdrs.insert(hk.clone(), hs.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok((status, resp_hdrs, resp_body))
        })();

        let fuel_used = vm.steps_executed;
        metrics.fuel_total.fetch_add(fuel_used, Ordering::Relaxed);
        let (status, headers, body, err_note) = match run_res {
            Ok((st, h, b)) => (st, h, b, None),
            Err(msg) => (
                500,
                BTreeMap::new(),
                format!("Internal Server Error: {}\n", msg),
                Some(msg),
            ),
        };
        record_status_metric(metrics, status);

        if status >= 500 || err_note.is_some() {
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            if let (Some(ref dir), Some(ref rec)) = (&cfg.record_failures_dir, &vm.recorder) {
                let _ = fs::create_dir_all(dir);
                let safe_id: String = req_id
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                let base_id = if safe_id.is_empty() { "req" } else { &safe_id };
                let trace_path = Path::new(dir).join(format!("{}.trace.json", base_id));
                let _ = rec.write_to_file(&trace_path);
                write_failure_request_sidecar(dir, base_id, &req, status, fuel_used, err_note.as_deref());
            }
        }

        let resp_keep_alive = can_keep_alive && status < 500;
        write_http_response(
            reader.get_mut(),
            status,
            &headers,
            &body,
            &req_id,
            is_head,
            resp_keep_alive,
        );
        if cfg.access_logs {
            emit_access_log(
                &req_id,
                &req.method,
                &req.path,
                status,
                fuel_used,
                start.elapsed().as_millis(),
                err_note.as_deref(),
            );
        }
        if !resp_keep_alive {
            return;
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn handle_ws_session(
    reader: &mut BufReader<ConnStream>,
    peer_ip: Option<IpAddr>,
    verified_payload: &[u8],
    result_type_id: u16,
    ws_fn: &str,
    path: &str,
    req_id: &str,
    cfg: &ServeConfig,
    metrics: &ServerMetrics,
    limiter: Option<&RateLimiter>,
) {
    use crate::ws::{read_ws_frame, write_ws_close, write_ws_frame, WsOpcode, DEFAULT_WS_MAX_PAYLOAD};
    const MAX_WS_MSGS: usize = 10_000;
    let max_payload = cfg.max_body_bytes.clamp(128, DEFAULT_WS_MAX_PAYLOAD);
    let read_to = Duration::from_millis(cfg.body_timeout_ms.max(500));
    let mut frag_opcode: Option<WsOpcode> = None;
    let mut frag_buf: Vec<u8> = Vec::new();
    let mut msg_count: usize = 0;

    loop {
        reader.get_ref().set_read_timeout(Some(read_to));
        let frame = match read_ws_frame(reader, max_payload, true) {
            Ok(f) => f,
            Err(err) => {
                let _ = write_ws_close(reader.get_mut(), err.close_code, &err.message);
                return;
            }
        };
        match frame.opcode {
            WsOpcode::Close => {
                let _ = write_ws_close(reader.get_mut(), 1000, "bye");
                return;
            }
            WsOpcode::Ping => {
                if write_ws_frame(reader.get_mut(), WsOpcode::Pong, &frame.payload, None).is_err() {
                    return;
                }
            }
            WsOpcode::Pong => {}
            WsOpcode::Text | WsOpcode::Binary | WsOpcode::Continuation => {
                let assembled_text = if frame.opcode == WsOpcode::Continuation {
                    let Some(orig_op) = frag_opcode else {
                        let _ = write_ws_close(reader.get_mut(), 1002, "Unexpected continuation frame");
                        return;
                    };
                    if frag_buf.len().saturating_add(frame.payload.len()) > max_payload {
                        let _ = write_ws_close(reader.get_mut(), 1009, "Assembled message exceeds limit");
                        return;
                    }
                    frag_buf.extend_from_slice(&frame.payload);
                    if !frame.fin {
                        continue;
                    }
                    frag_opcode = None;
                    let bytes = std::mem::take(&mut frag_buf);
                    if orig_op != WsOpcode::Text {
                        continue;
                    }
                    match String::from_utf8(bytes) {
                        Ok(s) => s,
                        Err(_) => {
                            let _ = write_ws_close(reader.get_mut(), 1007, "Invalid UTF-8 in fragmented text");
                            return;
                        }
                    }
                } else {
                    if frag_opcode.is_some() {
                        let _ = write_ws_close(reader.get_mut(), 1002, "Interleaved data frame during fragmentation");
                        return;
                    }
                    if !frame.fin {
                        frag_opcode = Some(frame.opcode);
                        frag_buf = frame.payload;
                        continue;
                    }
                    if frame.opcode != WsOpcode::Text {
                        continue;
                    }
                    match String::from_utf8(frame.payload) {
                        Ok(s) => s,
                        Err(_) => {
                            let _ = write_ws_close(reader.get_mut(), 1007, "Invalid UTF-8 in text frame");
                            return;
                        }
                    }
                };

                msg_count += 1;
                if msg_count > MAX_WS_MSGS {
                    let _ = write_ws_close(reader.get_mut(), 1008, "WebSocket message limit reached");
                    return;
                }
                if let (Some(lim), Some(ip)) = (limiter, peer_ip) {
                    if !lim.allow(ip) {
                        metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                        let _ = write_ws_close(reader.get_mut(), 1008, "Rate limit exceeded");
                        return;
                    }
                }

                let Ok(module) = decode_flb_payload(verified_payload) else {
                    let _ = write_ws_close(reader.get_mut(), 1011, "Internal decode error");
                    return;
                };
                metrics.requests.fetch_add(1, Ordering::Relaxed);
                let mut sink = std::io::sink();
                let mut vm = FlowVM::new(cfg.policy.clone(), &mut sink);
                vm.result_type_id = result_type_id;
                if let Some(steps) = cfg.max_steps {
                    vm.set_max_steps(steps);
                }
                if let Some(mb) = cfg.max_mem_mb {
                    vm.set_max_mem_mb(mb);
                }
                if let Some(ms) = cfg.timeout_ms {
                    vm.set_timeout_ms(ms);
                }
                let _ = (path, req_id);
                let reply = (|| -> Result<String, String> {
                    vm.run(&module).map_err(|e| format!("[{}] {}", e.code, e.message))?;
                    let slot = module
                        .global_names
                        .iter()
                        .position(|n| n == ws_fn)
                        .ok_or_else(|| format!("WebSocket handler '{}' not found", ws_fn))?;
                    let callee = vm
                        .get_global(slot)
                        .cloned()
                        .ok_or_else(|| format!("WebSocket handler '{}' uninitialized", ws_fn))?;
                    let span = SourceSpan {
                        file: "<ws_serve>".to_string(),
                        line: 1,
                        col: 1,
                        end_line: 1,
                        end_col: 1,
                    };
                    let val = vm
                        .call_value(callee, vec![Value::Str(assembled_text)], &span)
                        .map_err(|e| format!("[{}] {}", e.code, e.message))?;
                    Ok(val.format_flow())
                })();
                metrics.fuel_total.fetch_add(vm.steps_executed, Ordering::Relaxed);
                match reply {
                    Ok(out) => {
                        if write_ws_frame(reader.get_mut(), WsOpcode::Text, out.as_bytes(), None).is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        metrics.errors.fetch_add(1, Ordering::Relaxed);
                        let _ = write_ws_frame(reader.get_mut(), WsOpcode::Text, format!("ERROR: {}", e).as_bytes(), None);
                    }
                }
            }
        }
    }
}

/// Runs the hardened HTTP/1.1 server until `stop` becomes true (or listener fails).
/// Calls `on_ready(local_addr)` once bound so tests can bind port `0` cleanly.
#[cfg(not(target_arch = "wasm32"))]
pub fn serve_flb<F>(
    flb_bytes: Vec<u8>,
    req_type_id: u32,
    cfg: ServeConfig,
    stop: Arc<AtomicBool>,
    on_ready: F,
) -> Result<(), String>
where
    F: FnOnce(std::net::SocketAddr),
{
    let (verified_payload, result_type_id) = extract_verified_flb(&flb_bytes)?;
    // Fail fast at startup if configured HTTP or WebSocket handler is missing from bytecode.
    {
        let startup_mod = decode_flb_payload(&verified_payload)?;
        if !startup_mod.global_names.iter().any(|n| n == &cfg.handler_name) {
            return Err(format!(
                "Handler function '{}' not found in module (pass --fn=<name> or define fn {}(req: HttpReq) -> HttpResp)",
                cfg.handler_name, cfg.handler_name
            ));
        }
        if let Some(ref ws_fn) = cfg.ws_handler_name {
            if !startup_mod.global_names.iter().any(|n| n == ws_fn) {
                return Err(format!(
                    "WebSocket handler function '{}' not found in module (check --ws-fn=<name>)",
                    ws_fn
                ));
            }
        }
    }
    #[cfg(feature = "tls")]
    let tls_cfg: Option<Arc<rustls::ServerConfig>> = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(c), Some(k)) => Some(load_tls_config(c, k)?),
        (None, None) => None,
        _ => return Err("Both --tls-cert and --tls-key must be provided together".to_string()),
    };
    #[cfg(not(feature = "tls"))]
    if cfg.tls_cert.is_some() || cfg.tls_key.is_some() {
        return Err("Feature 'tls' not enabled in this build. Rebuild with: cargo build --release --features tls".to_string());
    }
    let bind_addr = format!("{}:{}", cfg.host, cfg.port);
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("Failed binding {}: {}", bind_addr, e))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed reading local address: {}", e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed configuring listener: {}", e))?;
    on_ready(local_addr);

    let max_conns = cfg.max_conns.clamp(1, 256);
    let worker_count = if cfg.workers == 0 {
        max_conns.min(16)
    } else {
        cfg.workers.clamp(1, max_conns)
    };
    let shared_payload = Arc::new(verified_payload);
    let shared_cfg = Arc::new(cfg.clone());
    let metrics = Arc::new(ServerMetrics {
        requests: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        rate_limited: AtomicU64::new(0),
        status_2xx: AtomicU64::new(0),
        status_4xx: AtomicU64::new(0),
        status_5xx: AtomicU64::new(0),
        fuel_total: AtomicU64::new(0),
        active: AtomicUsize::new(0),
        active_ws: AtomicUsize::new(0),
    });
    let limiter = cfg.rate_limit_rps.map(|rps| Arc::new(RateLimiter::new(rps)));

    let (tx, rx) = mpsc::sync_channel::<(TcpStream, Option<IpAddr>)>(max_conns);
    let shared_rx = Arc::new(Mutex::new(rx));
    let mut workers = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let rx_c = shared_rx.clone();
        let p_c = shared_payload.clone();
        let cfg_c = shared_cfg.clone();
        let m_c = metrics.clone();
        let lim_c = limiter.clone();
        #[cfg(feature = "tls")]
        let tls_c = tls_cfg.clone();
        workers.push(std::thread::spawn(move || loop {
            let job = {
                let Ok(guard) = rx_c.lock() else {
                    break;
                };
                guard.recv()
            };
            let Ok((stream, peer_ip)) = job else {
                break;
            };
            let conn = {
                #[cfg(feature = "tls")]
                {
                    if let Some(ref tc) = tls_c {
                        let hs_to = Some(Duration::from_millis(cfg_c.header_timeout_ms.max(100)));
                        let _ = stream.set_read_timeout(hs_to);
                        let _ = stream.set_write_timeout(hs_to);
                        match rustls::ServerConnection::new(tc.clone()) {
                            Ok(sc) => ConnStream::Tls(Box::new(rustls::StreamOwned::new(sc, stream))),
                            Err(_) => {
                                m_c.active.fetch_sub(1, Ordering::Relaxed);
                                continue;
                            }
                        }
                    } else {
                        ConnStream::Plain(stream)
                    }
                }
                #[cfg(not(feature = "tls"))]
                {
                    ConnStream::Plain(stream)
                }
            };
            handle_connection(
                conn,
                peer_ip,
                &p_c,
                result_type_id,
                req_type_id,
                &cfg_c,
                &m_c,
                lim_c.as_deref(),
            );
            m_c.active.fetch_sub(1, Ordering::Relaxed);
        }));
    }

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                let _ = stream.set_nonblocking(false);
                if metrics.active.load(Ordering::Relaxed) >= max_conns {
                    let mut s = stream;
                    let rid = next_req_id();
                    let mut h = BTreeMap::new();
                    h.insert("Retry-After".to_string(), "1".to_string());
                    write_http_response(
                        &mut s,
                        503,
                        &h,
                        "Server busy (max_conns reached)\n",
                        &rid,
                        false,
                        false,
                    );
                    metrics.errors.fetch_add(1, Ordering::Relaxed);
                    record_status_metric(&metrics, 503);
                    continue;
                }
                metrics.active.fetch_add(1, Ordering::Relaxed);
                match tx.try_send((stream, Some(peer_addr.ip()))) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full((mut s, _)))
                    | Err(mpsc::TrySendError::Disconnected((mut s, _))) => {
                        metrics.active.fetch_sub(1, Ordering::Relaxed);
                        let rid = next_req_id();
                        let mut h = BTreeMap::new();
                        h.insert("Retry-After".to_string(), "1".to_string());
                        write_http_response(
                            &mut s,
                            503,
                            &h,
                            "Server queue full\n",
                            &rid,
                            false,
                            false,
                        );
                        metrics.errors.fetch_add(1, Ordering::Relaxed);
                        record_status_metric(&metrics, 503);
                    }
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                drop(tx);
                for w in workers {
                    let _ = w.join();
                }
                return Err(format!("Accept error: {}", e));
            }
        }
    }

    // Graceful drain: close job channel and join all workers.
    drop(tx);
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

// ==================== OS Signal Graceful Shutdown (zero-dep FFI) ====================

#[cfg(not(target_arch = "wasm32"))]
static SHUTDOWN_FLAG: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

#[cfg(windows)]
extern "system" {
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[cfg(windows)]
unsafe extern "system" fn windows_ctrl_handler(_ctrl_type: u32) -> i32 {
    if let Ok(guard) = SHUTDOWN_FLAG.try_lock() {
        if let Some(ref flag) = *guard {
            flag.store(true, Ordering::Relaxed);
            return 1;
        }
    }
    0
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
extern "C" fn unix_signal_handler(_sig: i32) {
    if let Ok(guard) = SHUTDOWN_FLAG.try_lock() {
        if let Some(ref flag) = *guard {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

/// Registers a zero-dep OS signal handler (`SIGINT`/`SIGTERM` on Unix, Ctrl-C/Close on Windows)
/// that sets `stop` to true so `serve_flb` exits the accept loop and drains in-flight requests.
#[cfg(not(target_arch = "wasm32"))]
pub fn install_shutdown_signal(stop: Arc<AtomicBool>) {
    if let Ok(mut guard) = SHUTDOWN_FLAG.lock() {
        *guard = Some(stop);
    }
    #[cfg(windows)]
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(windows_ctrl_handler), 1);
    }
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    unsafe {
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        let _ = signal(SIGINT, unix_signal_handler);
        let _ = signal(SIGTERM, unix_signal_handler);
    }
}

// ==================== Deterministic HTTP Sidecar Replay (`flow replay-http`) ====================

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct ReplayHttpReport {
    pub request_id: String,
    pub status: i64,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub fuel_used: u64,
    pub body_hash_match: Option<bool>,
    pub handler_error: Option<String>,
}

/// Replays a captured `<id>.req.json` sidecar deterministically against a compiled FLB2 handler.
#[cfg(not(target_arch = "wasm32"))]
pub fn replay_http_sidecar(
    sidecar_json: &str,
    flb_bytes: &[u8],
    req_type_id: u32,
    handler_name: &str,
    body_override: Option<&str>,
    trace_path: Option<&str>,
    policy: CapabilityPolicy,
    max_steps: Option<u64>,
) -> Result<ReplayHttpReport, String> {
    let parsed = crate::stdlib::parse_json(sidecar_json)
        .map_err(|e| format!("Invalid .req.json sidecar: {}", e))?;
    let crate::stdlib::JsonVal::Obj(obj) = parsed else {
        return Err("Expected JSON object in .req.json sidecar".to_string());
    };
    let get_str = |k: &str| -> String {
        match obj.get(k) {
            Some(crate::stdlib::JsonVal::Str(s)) => s.clone(),
            _ => String::new(),
        }
    };
    let request_id = {
        let s = get_str("request_id");
        if s.is_empty() { "replay".to_string() } else { s }
    };
    let method = {
        let s = get_str("method");
        if s.is_empty() { "GET".to_string() } else { s }
    };
    let path = {
        let s = get_str("path");
        if s.is_empty() { "/".to_string() } else { s }
    };
    let query = get_str("query");
    let expected_sha = get_str("body_sha256");
    let mut headers: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(crate::stdlib::JsonVal::Obj(hm)) = obj.get("headers") {
        for (hk, hv) in hm {
            if let crate::stdlib::JsonVal::Str(hs) = hv {
                headers.insert(hk.to_ascii_lowercase(), Value::Str(hs.clone()));
            }
        }
    }
    let body = body_override.unwrap_or("").to_string();
    let body_hash_match = if body_override.is_some() && !expected_sha.is_empty() {
        Some(sha256_hex(body.as_bytes()) == expected_sha)
    } else {
        None
    };

    let (verified_payload, result_type_id) = extract_verified_flb(flb_bytes)?;
    let module = decode_flb_payload(&verified_payload)?;
    let mut sink = std::io::sink();
    let mut vm = FlowVM::new(policy, &mut sink);
    vm.result_type_id = result_type_id;
    if let Some(steps) = max_steps {
        vm.set_max_steps(steps);
    }
    if let Some(tp) = trace_path {
        let rep = crate::trace::TraceReplayer::from_file(Path::new(tp))?;
        vm.replayer = Some(rep);
    }

    let run_res = (|| -> Result<(i64, BTreeMap<String, String>, String), String> {
        vm.run(&module)
            .map_err(|e| format!("[{}] {}", e.code, e.message))?;
        let fn_slot = module
            .global_names
            .iter()
            .position(|n| n == handler_name)
            .ok_or_else(|| format!("Handler function '{}' not found", handler_name))?;
        let callee = vm
            .get_global(fn_slot)
            .cloned()
            .ok_or_else(|| format!("Handler '{}' is uninitialized", handler_name))?;
        let req_val = Value::Record(Box::new(RecordData {
            type_id: req_type_id,
            type_name: std::rc::Rc::from("HttpReq"),
            field_names: std::rc::Rc::from(vec![
                "body".to_string(),
                "headers".to_string(),
                "method".to_string(),
                "path".to_string(),
                "query".to_string(),
                "request_id".to_string(),
            ]),
            fields: vec![
                Value::Str(body.clone()),
                Value::Map(headers),
                Value::Str(method),
                Value::Str(path),
                Value::Str(query),
                Value::Str(request_id.clone()),
            ],
        }));
        let span = SourceSpan {
            file: "<replay_http>".to_string(),
            line: 1,
            col: 1,
            end_line: 1,
            end_col: 1,
        };
        let resp_val = vm
            .call_value(callee, vec![req_val], &span)
            .map_err(|e| format!("[{}] {}", e.code, e.message))?;
        let Value::Record(r) = resp_val else {
            return Err("Handler must return HttpResp record".to_string());
        };
        let mut status = 200i64;
        let mut resp_hdrs = BTreeMap::new();
        let mut resp_body = String::new();
        for (fname, fval) in r.field_names.iter().zip(r.fields.iter()) {
            match (fname.as_str(), fval) {
                ("status", Value::Int(i)) => status = *i,
                ("body", Value::Str(s)) => resp_body = s.clone(),
                ("headers", Value::Map(m)) => {
                    for (hk, hv) in m {
                        if let Value::Str(hs) = hv {
                            resp_hdrs.insert(hk.clone(), hs.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        Ok((status, resp_hdrs, resp_body))
    })();

    let fuel_used = vm.steps_executed;
    match run_res {
        Ok((status, headers, body)) => Ok(ReplayHttpReport {
            request_id,
            status,
            headers,
            body,
            fuel_used,
            body_hash_match,
            handler_error: None,
        }),
        Err(msg) => Ok(ReplayHttpReport {
            request_id,
            status: 500,
            headers: BTreeMap::new(),
            body: String::new(),
            fuel_used,
            body_hash_match,
            handler_error: Some(msg),
        }),
    }
}

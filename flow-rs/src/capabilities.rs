//! Capability sandboxing policy (deny-by-default) and static manifest scanner.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::ast::*;

fn canonicalize_dir_or_path(raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    // Resolve non-existent target files by canonicalizing their nearest existing parent
    let mut suffix = Vec::new();
    let mut cur = p.to_path_buf();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        } else {
            break;
        }
        if !cur.pop() {
            break;
        }
    }
    let mut base = std::fs::canonicalize(&cur).unwrap_or(cur);
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    base
}

fn is_within(target: &Path, allowed: &Path) -> bool {
    target.starts_with(allowed)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_any(value: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| glob_match(pat, value))
}

fn extract_url_host(url: &str) -> Option<&str> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split('/').next()?.split('?').next()?.split('#').next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        &host_port[1..end]
    } else {
        host_port.split(':').next()?
    };
    if host.is_empty() { None } else { Some(host) }
}

fn is_blocked_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0 // 0.0.0.0/8 ("this network")
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmarking 198.18.0.0/15
        || o[0] >= 240 // Reserved 240.0.0.0/4
}

fn is_blocked_ssrf_host(host_lower: &str) -> bool {
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return true;
    }
    let bare = host_lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_lower);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => is_blocked_ipv4(v4),
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return is_blocked_ipv4(mapped);
                }
                let seg0 = v6.segments()[0];
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                    || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
            }
        };
    }
    false
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CapabilityPolicy {
    pub read_allowed: bool,
    pub write_allowed: bool,
    pub net_allowed: bool,
    pub env_allowed: bool,
    pub ffi_allowed: bool,
    pub db_allowed: bool,
    pub wasm_allowed: bool,
    read_dirs: Vec<PathBuf>,
    write_dirs: Vec<PathBuf>,
    pub net_hosts: Vec<String>,
    pub env_keys: Vec<String>,
    pub ffi_targets: Vec<String>,
    pub cmd_timeout_ms: u64,
    db_dirs: Vec<PathBuf>,
    wasm_dirs: Vec<PathBuf>,
}

#[allow(dead_code)]
impl CapabilityPolicy {
    pub fn allow_all() -> Self {
        Self {
            read_allowed: true,
            write_allowed: true,
            net_allowed: true,
            env_allowed: true,
            ffi_allowed: true,
            db_allowed: true,
            wasm_allowed: true,
            read_dirs: Vec::new(),
            write_dirs: Vec::new(),
            net_hosts: Vec::new(),
            env_keys: Vec::new(),
            ffi_targets: Vec::new(),
            cmd_timeout_ms: 5_000,
            db_dirs: Vec::new(),
            wasm_dirs: Vec::new(),
        }
    }

    pub fn deny_all() -> Self {
        Self {
            read_allowed: false,
            write_allowed: false,
            net_allowed: false,
            env_allowed: false,
            ffi_allowed: false,
            db_allowed: false,
            wasm_allowed: false,
            read_dirs: Vec::new(),
            write_dirs: Vec::new(),
            net_hosts: Vec::new(),
            env_keys: Vec::new(),
            ffi_targets: Vec::new(),
            cmd_timeout_ms: 5_000,
            db_dirs: Vec::new(),
            wasm_dirs: Vec::new(),
        }
    }

    pub fn with_dirs(
        read_allowed: bool,
        write_allowed: bool,
        net_allowed: bool,
        env_allowed: bool,
        ffi_allowed: bool,
        read_dirs: Vec<String>,
        write_dirs: Vec<String>,
        net_hosts: Vec<String>,
        env_keys: Vec<String>,
        ffi_targets: Vec<String>,
    ) -> Self {
        Self {
            read_allowed,
            write_allowed,
            net_allowed,
            env_allowed,
            ffi_allowed,
            db_allowed: false,
            wasm_allowed: false,
            read_dirs: read_dirs.iter().map(|d| canonicalize_dir_or_path(d)).collect(),
            write_dirs: write_dirs.iter().map(|d| canonicalize_dir_or_path(d)).collect(),
            net_hosts,
            env_keys,
            ffi_targets,
            cmd_timeout_ms: 5_000,
            db_dirs: Vec::new(),
            wasm_dirs: Vec::new(),
        }
    }

    pub fn with_cmd_timeout_ms(mut self, ms: u64) -> Self {
        if ms > 0 {
            self.cmd_timeout_ms = ms;
        }
        self
    }

    /// Returns true only when unrestricted env access was explicitly granted (e.g. `--allow-all` or `--allow-env=*`).
    pub fn allow_all_env(&self) -> bool {
        self.env_allowed && (self.env_keys.is_empty() || self.env_keys.iter().any(|k| k == "*"))
    }

    pub fn with_db_dirs(mut self, dirs: Vec<String>) -> Self {
        self.db_allowed = !dirs.is_empty();
        if dirs.iter().any(|d| d == "*") {
            self.db_dirs.clear();
        } else {
            self.db_dirs = dirs
                .iter()
                .filter(|d| d.as_str() != ":memory:")
                .map(|d| canonicalize_dir_or_path(d))
                .collect();
            // Keep marker when only ":memory:" is allowed so arbitrary file paths stay blocked.
            if self.db_dirs.is_empty() && dirs.iter().any(|d| d == ":memory:") {
                self.db_dirs.push(PathBuf::from(":memory:"));
            }
        }
        self
    }

    pub fn with_wasm_dirs(mut self, dirs: Vec<String>) -> Self {
        self.wasm_allowed = !dirs.is_empty();
        if dirs.iter().any(|d| d == "*") {
            self.wasm_dirs.clear();
        } else {
            self.wasm_dirs = dirs.iter().map(|d| canonicalize_dir_or_path(d)).collect();
        }
        self
    }

    /// Monotonically narrows this policy for a `sandbox(...)` block.
    /// Returns `Err(...)` if the requested allow-list tries to widen authority beyond `self`.
    pub fn narrow(
        &self,
        allow_read: Option<&[String]>,
        allow_write: Option<&[String]>,
        allow_net: Option<&[String]>,
        allow_env: Option<&[String]>,
        allow_ffi: Option<&[String]>,
        allow_db: Option<&[String]>,
        allow_wasm: Option<&[String]>,
    ) -> Result<Self, String> {
        let mut next = self.clone();

        if let Some(req) = allow_read {
            if req.is_empty() {
                next.read_allowed = false;
                next.read_dirs.clear();
            } else {
                if !self.read_allowed {
                    return Err("sandbox cannot widen fs.read authority".to_string());
                }
                let mut dirs = Vec::new();
                for d in req {
                    let c = canonicalize_dir_or_path(d);
                    if !self.read_dirs.is_empty() && !self.read_dirs.iter().any(|pd| is_within(&c, pd)) {
                        return Err(format!("sandbox cannot widen fs.read to {:?}", d));
                    }
                    dirs.push(c);
                }
                next.read_dirs = dirs;
            }
        }
        if let Some(req) = allow_write {
            if req.is_empty() {
                next.write_allowed = false;
                next.write_dirs.clear();
            } else {
                if !self.write_allowed {
                    return Err("sandbox cannot widen fs.write authority".to_string());
                }
                let mut dirs = Vec::new();
                for d in req {
                    let c = canonicalize_dir_or_path(d);
                    if !self.write_dirs.is_empty() && !self.write_dirs.iter().any(|pd| is_within(&c, pd)) {
                        return Err(format!("sandbox cannot widen fs.write to {:?}", d));
                    }
                    dirs.push(c);
                }
                next.write_dirs = dirs;
            }
        }
        if let Some(req) = allow_net {
            if req.is_empty() {
                next.net_allowed = false;
                next.net_hosts.clear();
            } else {
                if !self.net_allowed {
                    return Err("sandbox cannot widen net.http authority".to_string());
                }
                if !self.net_hosts.is_empty() && !self.net_hosts.iter().any(|p| p == "*") {
                    for h in req {
                        if !match_any(h, &self.net_hosts) {
                            return Err(format!("sandbox cannot widen net.http to {:?}", h));
                        }
                    }
                }
                next.net_hosts = req.to_vec();
            }
        }
        if let Some(req) = allow_env {
            if req.is_empty() {
                next.env_allowed = false;
                next.env_keys.clear();
            } else {
                if !self.env_allowed {
                    return Err("sandbox cannot widen env.read authority".to_string());
                }
                if !self.allow_all_env() {
                    for k in req {
                        if !match_any(k, &self.env_keys) {
                            return Err(format!("sandbox cannot widen env.read to {:?}", k));
                        }
                    }
                }
                next.env_keys = req.to_vec();
            }
        }
        if let Some(req) = allow_ffi {
            if req.is_empty() {
                next.ffi_allowed = false;
                next.ffi_targets.clear();
            } else {
                if !self.ffi_allowed {
                    return Err("sandbox cannot widen ffi.call authority".to_string());
                }
                if !self.ffi_targets.is_empty() && !self.ffi_targets.iter().any(|p| p == "*") {
                    for t in req {
                        if !match_any(t, &self.ffi_targets) {
                            return Err(format!("sandbox cannot widen ffi.call to {:?}", t));
                        }
                    }
                }
                next.ffi_targets = req.to_vec();
            }
        }
        if let Some(req) = allow_db {
            if req.is_empty() {
                next.db_allowed = false;
                next.db_dirs.clear();
            } else {
                if !self.db_allowed {
                    return Err("sandbox cannot widen db.sqlite authority".to_string());
                }
                if !self.db_dirs.is_empty() {
                    let only_mem = self.db_dirs.len() == 1 && self.db_dirs[0].as_os_str() == ":memory:";
                    for d in req {
                        if d == ":memory:" {
                            continue;
                        }
                        if only_mem {
                            return Err(format!("sandbox cannot widen db.sqlite to {:?}", d));
                        }
                        let c = canonicalize_dir_or_path(d);
                        if !self.db_dirs.iter().any(|pd| is_within(&c, pd)) {
                            return Err(format!("sandbox cannot widen db.sqlite to {:?}", d));
                        }
                    }
                }
                next = next.with_db_dirs(req.to_vec());
            }
        }
        if let Some(req) = allow_wasm {
            if req.is_empty() {
                next.wasm_allowed = false;
                next.wasm_dirs.clear();
            } else {
                if !self.wasm_allowed {
                    return Err("sandbox cannot widen wasm.exec authority".to_string());
                }
                if !self.wasm_dirs.is_empty() {
                    for d in req {
                        let c = canonicalize_dir_or_path(d);
                        if !self.wasm_dirs.iter().any(|pd| is_within(&c, pd)) {
                            return Err(format!("sandbox cannot widen wasm.exec to {:?}", d));
                        }
                    }
                }
                next = next.with_wasm_dirs(req.to_vec());
            }
        }
        Ok(next)
    }

    pub fn check_read(&self, path: &str) -> Option<String> {
        if !self.read_allowed {
            return Some(format!("Permission denied: fs.read is disabled for {:?}", path));
        }
        if !self.read_dirs.is_empty() {
            let real = canonicalize_dir_or_path(path);
            if !self.read_dirs.iter().any(|d| is_within(&real, d)) {
                return Some(format!("Permission denied: fs.read not allowed for {:?}", path));
            }
        }
        None
    }

    pub fn check_write(&self, path: &str) -> Option<String> {
        if !self.write_allowed {
            return Some(format!("Permission denied: fs.write is disabled for {:?}", path));
        }
        if !self.write_dirs.is_empty() {
            let real = canonicalize_dir_or_path(path);
            if !self.write_dirs.iter().any(|d| is_within(&real, d)) {
                return Some(format!("Permission denied: fs.write not allowed for {:?}", path));
            }
        }
        None
    }

    pub fn check_net(&self, url: &str) -> Option<String> {
        if !self.net_allowed {
            return Some(format!("Permission denied: net.http is disabled for {:?}", url));
        }
        let Some(host) = extract_url_host(url) else {
            return Some(format!("Invalid URL (missing hostname): {:?}", url));
        };
        let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
        let exact_allowed = self
            .net_hosts
            .iter()
            .any(|p| !p.contains('*') && !p.contains('?') && p.trim_end_matches('.').eq_ignore_ascii_case(&host_lower));
        if !self.net_hosts.is_empty() && !match_any(&host_lower, &self.net_hosts) {
            return Some(format!("Permission denied: net.http not allowed for host {:?}", host));
        }
        // Under wildcard / --allow-net=* grants, block loopback, private, link-local, and cloud metadata targets.
        if !exact_allowed && is_blocked_ssrf_host(&host_lower) {
            return Some(format!(
                "Permission denied: net.http blocked private/metadata host {:?} under wildcard allowlist (allow it explicitly if intentional)",
                host
            ));
        }
        None
    }

    /// DNS-pinned SSRF check returning all validated `SocketAddr`s so HTTP clients can
    /// plug them directly into a custom resolver and eliminate DNS-rebinding TOCTOU.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn check_net_resolve_pinned_addrs(
        &self,
        url: &str,
    ) -> Result<(String, u16, Vec<std::net::SocketAddr>), String> {
        use std::net::ToSocketAddrs;
        if let Some(msg) = self.check_net(url) {
            return Err(msg);
        }
        let (scheme_raw, rest) = url
            .split_once("://")
            .ok_or_else(|| format!("Invalid URL: {:?}", url))?;
        let scheme = scheme_raw.to_ascii_lowercase();
        let default_port: u16 = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            other => {
                return Err(format!(
                    "Unsupported URL scheme {:?} (only http and https are allowed)",
                    other
                ));
            }
        };
        let authority = rest
            .split('/')
            .next()
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let (host, port) = if host_port.starts_with('[') {
            let end = host_port
                .find(']')
                .ok_or_else(|| format!("Invalid IPv6 URL host: {:?}", url))?;
            let h = &host_port[1..end];
            let tail = &host_port[end + 1..];
            let p = if tail.is_empty() {
                default_port
            } else if let Some(ps) = tail.strip_prefix(':') {
                ps.parse::<u16>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| format!("Invalid port in URL: {:?}", url))?
            } else {
                return Err(format!("Invalid IPv6 authority in URL: {:?}", url));
            };
            (h.to_string(), p)
        } else if let Some((h, ps)) = host_port.rsplit_once(':') {
            let p = ps
                .parse::<u16>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| format!("Invalid port in URL: {:?}", url))?;
            (h.to_string(), p)
        } else {
            (host_port.to_string(), default_port)
        };
        let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
        let exact_allowed = self.net_hosts.iter().any(|p| {
            !p.contains('*')
                && !p.contains('?')
                && p.trim_end_matches('.').eq_ignore_ascii_case(&host_lower)
        });
        let addrs: Vec<std::net::SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for {:?}: {}", host, e))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("DNS resolution returned no addresses for {:?}", host));
        }
        if !exact_allowed {
            for sa in &addrs {
                let ip_str = sa.ip().to_string();
                if is_blocked_ssrf_host(&ip_str) {
                    return Err(format!(
                        "Permission denied: DNS-pinned SSRF check blocked {:?} -> {} (private/loopback/metadata IP)",
                        host, ip_str
                    ));
                }
            }
        }
        Ok((host, port, addrs))
    }

    /// DNS-pinned SSRF check returning the first validated `(host, port, ip)`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn check_net_resolve_pinned(&self, url: &str) -> Result<(String, u16, std::net::IpAddr), String> {
        let (host, port, addrs) = self.check_net_resolve_pinned_addrs(url)?;
        Ok((host, port, addrs[0].ip()))
    }

    pub fn check_env(&self, key: &str) -> Option<String> {
        if !self.env_allowed {
            return Some(format!("Permission denied: env.read is disabled for {:?}", key));
        }
        if !self.env_keys.is_empty() && !match_any(key, &self.env_keys) {
            return Some(format!("Permission denied: env.read not allowed for {:?}", key));
        }
        None
    }

    pub fn check_ffi(&self, target: &str) -> Option<String> {
        if !self.ffi_allowed {
            return Some(format!("Permission denied: ffi.call is disabled for {:?}", target));
        }
        if !self.ffi_targets.is_empty() && !match_any(target, &self.ffi_targets) {
            return Some(format!("Permission denied: ffi.call not allowed for {:?}", target));
        }
        None
    }

    pub fn check_db(&self, path: &str) -> Option<String> {
        if !self.db_allowed {
            return Some(format!("Permission denied: db.sqlite is disabled for {:?}", path));
        }
        if path == ":memory:" {
            return None;
        }
        if !self.db_dirs.is_empty() {
            let real = canonicalize_dir_or_path(path);
            if !self.db_dirs.iter().any(|d| d.as_os_str() != ":memory:" && is_within(&real, d)) {
                return Some(format!("Permission denied: db.sqlite not allowed for {:?}", path));
            }
        }
        None
    }

    pub fn check_wasm(&self, path: &str) -> Option<String> {
        if !self.wasm_allowed {
            return Some(format!("Permission denied: wasm.exec is disabled for {:?}", path));
        }
        if !self.wasm_dirs.is_empty() {
            let real = canonicalize_dir_or_path(path);
            if !self.wasm_dirs.iter().any(|d| is_within(&real, d)) {
                return Some(format!("Permission denied: wasm.exec not allowed for {:?}", path));
            }
        }
        None
    }
}

pub fn builtin_capability(name: &str) -> Option<&'static str> {
    match name {
        "read_file" | "exists" | "list_dir" => Some("fs.read"),
        "write_file" | "mkdir_all" | "remove_file" => Some("fs.write"),
        "http_get" | "http_post" | "http_request" | "http_get_headers" | "http_post_json" | "http_fetch" | "http_fetch_retry" | "http_batch" | "ai_complete" | "ai_json" => Some("net.http"),
        "env_get" => Some("env.read"),
        "db_exec" | "db_query" | "db_exec_params" | "db_query_params" => Some("db.sqlite"),
        "wasm_call_i64" | "wasm_call_str" | "wasm_call_f64" | "wasm_call_f64_list" | "wasm_call_bytes" => Some("wasm.exec"),
        _ => None,
    }
}

pub fn collect_capability_details(program: &Program) -> (Vec<String>, Vec<String>) {
    let mut caps: HashSet<String> = HashSet::new();
    let mut ffi_targets: HashSet<String> = HashSet::new();
    let mut extern_map: HashMap<String, String> = HashMap::new();
    for item in &program.items {
        if let TopItem::ExternFn(ext) = item {
            let tid = ext.binding.clone().unwrap_or_else(|| format!("host:{}", ext.name));
            extern_map.insert(ext.name.clone(), tid);
        }
    }

    let mark = |name: &str, caps: &mut HashSet<String>, ffi: &mut HashSet<String>| {
        if let Some(c) = builtin_capability(name) {
            caps.insert(c.to_string());
        } else if let Some(tid) = extern_map.get(name) {
            caps.insert("ffi.call".to_string());
            ffi.insert(tid.clone());
        }
    };

    fn visit_block(block: &Block, mark: &impl Fn(&str, &mut HashSet<String>, &mut HashSet<String>), caps: &mut HashSet<String>, ffi: &mut HashSet<String>) {
        for item in &block.items {
            match item {
                BlockItem::Let(l) => visit_expr(&l.value, mark, caps, ffi),
                BlockItem::Assign { value, .. } => visit_expr(value, mark, caps, ffi),
                BlockItem::Expr(e) => visit_expr(e, mark, caps, ffi),
            }
        }
    }

    fn visit_expr(expr: &Expr, mark: &impl Fn(&str, &mut HashSet<String>, &mut HashSet<String>), caps: &mut HashSet<String>, ffi: &mut HashSet<String>) {
        match expr {
            Expr::Call { callee, args, .. } => {
                if let Expr::Ident { name, .. } = callee.as_ref() {
                    mark(name, caps, ffi);
                }
                visit_expr(callee, mark, caps, ffi);
                for a in args {
                    visit_expr(a, mark, caps, ffi);
                }
            }
            Expr::Pipe { left, target, .. } => {
                visit_expr(left, mark, caps, ffi);
                if let Expr::Call { callee, args, .. } = target.as_ref() {
                    if let Expr::Ident { name, .. } = callee.as_ref() {
                        mark(name, caps, ffi);
                    }
                    visit_expr(callee, mark, caps, ffi);
                    for a in args {
                        visit_expr(a, mark, caps, ffi);
                    }
                } else {
                    if let Expr::Ident { name, .. } = target.as_ref() {
                        mark(name, caps, ffi);
                    }
                    visit_expr(target, mark, caps, ffi);
                }
            }
            Expr::Binary { left, right, .. } => {
                visit_expr(left, mark, caps, ffi);
                visit_expr(right, mark, caps, ffi);
            }
            Expr::Unary { operand, .. } => visit_expr(operand, mark, caps, ffi),
            Expr::Block(b) => visit_block(b, mark, caps, ffi),
            Expr::If { cond, then_block, else_branch, .. } => {
                visit_expr(cond, mark, caps, ffi);
                visit_block(then_block, mark, caps, ffi);
                match else_branch {
                    Some(ElseBranch::Block(b)) => visit_block(b, mark, caps, ffi),
                    Some(ElseBranch::If(e)) => visit_expr(e, mark, caps, ffi),
                    None => {}
                }
            }
            Expr::Match { subject, arms, .. } => {
                visit_expr(subject, mark, caps, ffi);
                for arm in arms {
                    match &arm.body {
                        ArmBody::Block(b) => visit_block(b, mark, caps, ffi),
                        ArmBody::Expr(e) => visit_expr(e, mark, caps, ffi),
                    }
                }
            }
            Expr::Lambda { body, .. } => match body.as_ref() {
                ArmBody::Block(b) => visit_block(b, mark, caps, ffi),
                ArmBody::Expr(e) => visit_expr(e, mark, caps, ffi),
            },
            Expr::List { elements, .. } => {
                for el in elements {
                    visit_expr(el, mark, caps, ffi);
                }
            }
            Expr::RecordLit { base, fields, .. } => {
                if let Some(b) = base {
                    visit_expr(b, mark, caps, ffi);
                }
                for f in fields {
                    visit_expr(&f.value, mark, caps, ffi);
                }
            }
            Expr::For { iter, body, .. } => {
                visit_expr(iter, mark, caps, ffi);
                visit_block(body, mark, caps, ffi);
            }
            Expr::Loop { max_iters, body, else_branch, .. } => {
                visit_expr(max_iters, mark, caps, ffi);
                visit_block(body, mark, caps, ffi);
                if let Some(eb) = else_branch {
                    visit_block(eb, mark, caps, ffi);
                }
            }
            Expr::Sandbox { options, body, .. } => {
                for (_, v) in options {
                    visit_expr(v, mark, caps, ffi);
                }
                visit_block(body, mark, caps, ffi);
            }
            Expr::DryRun { body, .. } => {
                visit_block(body, mark, caps, ffi);
            }
            Expr::Break { value: Some(v), .. } => visit_expr(v, mark, caps, ffi),
            Expr::Field { target, .. } => visit_expr(target, mark, caps, ffi),
            Expr::Index { target, index, .. } => {
                visit_expr(target, mark, caps, ffi);
                visit_expr(index, mark, caps, ffi);
            }
            Expr::Try { expr, .. } => visit_expr(expr, mark, caps, ffi),
            _ => {}
        }
    }

    for item in &program.items {
        match item {
            TopItem::Fn(f) => {
                for c in &f.contracts {
                    visit_expr(&c.expr, &mark, &mut caps, &mut ffi_targets);
                }
                visit_block(&f.body, &mark, &mut caps, &mut ffi_targets);
            }
            TopItem::Let(l) => visit_expr(&l.value, &mark, &mut caps, &mut ffi_targets),
            TopItem::Expr(e) => visit_expr(e, &mark, &mut caps, &mut ffi_targets),
            _ => {}
        }
    }

    let mut cap_vec: Vec<String> = caps.into_iter().collect();
    cap_vec.sort();
    let mut ffi_vec: Vec<String> = ffi_targets.into_iter().collect();
    ffi_vec.sort();
    (cap_vec, ffi_vec)
}

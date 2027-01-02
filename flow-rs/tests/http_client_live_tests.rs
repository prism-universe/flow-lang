//! Live loopback integration tests for `--features http`:
//! - `PinnedResolver` connects via pre-validated SocketAddrs and populates `url` + `retry_after`
//! - Cross-origin redirect strips `Authorization` and `Cookie` headers
//! - `http_fetch_retry` retries `503` with `Retry-After: 0` and succeeds on attempt 2

#![cfg(feature = "http")]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use flow::capabilities::CapabilityPolicy;
use flow::stdlib_ext::{http_fetch, http_fetch_retry};
use flow::vm::{FlowVM, Value};

fn spawn_one_shot_server<F>(handler: F) -> (std::net::SocketAddr, thread::JoinHandle<()>)
where
    F: FnOnce(String) -> String + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let jh = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let resp = handler(req);
        let _ = s.write_all(resp.as_bytes());
        let _ = s.flush();
    });
    (addr, jh)
}

#[test]
fn test_cross_origin_redirect_strips_credentials() {
    let (target_addr, t_jh) = spawn_one_shot_server(|req| {
        let low = req.to_ascii_lowercase();
        assert!(!low.contains("authorization:"), "Authorization leaked on redirect: {}", req);
        assert!(!low.contains("cookie:"), "Cookie leaked on redirect: {}", req);
        assert!(low.contains("x-trace: keep-me"), "non-sensitive header lost: {}", req);
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
    });
    let target_url = format!("http://localhost:{}/final", target_addr.port());
    let target_url_c = target_url.clone();
    let (redir_addr, r_jh) = spawn_one_shot_server(move |_req| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            target_url_c
        )
    });

    let policy = CapabilityPolicy::with_dirs(
        false, false, true, false, false,
        vec![], vec![],
        vec!["127.0.0.1".to_string(), "localhost".to_string()],
        vec![], vec![],
    );
    let mut out = Vec::new();
    let vm = FlowVM::new(policy, &mut out);
    let mut hdrs = BTreeMap::new();
    hdrs.insert("Authorization".to_string(), "Bearer super-secret".to_string());
    hdrs.insert("Cookie".to_string(), "sid=xyz".to_string());
    hdrs.insert("X-Trace".to_string(), "keep-me".to_string());

    let start_url = format!("http://127.0.0.1:{}/start", redir_addr.port());
    let res = http_fetch(&vm, "GET", &start_url, &hdrs, "");
    let Value::Variant { tag: 0, payload, .. } = res else {
        panic!("expected Ok, got {}", res.format_flow());
    };
    let Value::Map(m) = payload.as_ref() else {
        panic!("expected Map payload");
    };
    assert_eq!(m.get("body").unwrap().format_flow(), "ok");
    assert_eq!(m.get("url").unwrap().format_flow(), target_url);

    r_jh.join().unwrap();
    t_jh.join().unwrap();
}

#[test]
fn test_http_fetch_retry_respects_retry_after() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let jh = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let n = hits_c.fetch_add(1, Ordering::SeqCst);
            let resp = if n == 0 {
                "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
            };
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });

    let policy = CapabilityPolicy::with_dirs(
        false, false, true, false, false,
        vec![], vec![],
        vec!["127.0.0.1".to_string()],
        vec![], vec![],
    );
    let mut out = Vec::new();
    let vm = FlowVM::new(policy, &mut out);
    let url = format!("http://127.0.0.1:{}/flaky", addr.port());
    let res = http_fetch_retry(&vm, "GET", &url, &BTreeMap::new(), "", 3);
    let Value::Variant { tag: 0, payload, .. } = res else {
        panic!("expected Ok after retry, got {}", res.format_flow());
    };
    let Value::Map(m) = payload.as_ref() else {
        panic!("expected Map payload");
    };
    assert_eq!(m.get("status").unwrap().format_flow(), "200");
    assert_eq!(m.get("body").unwrap().format_flow(), "done");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    jh.join().unwrap();
}

#[test]
fn test_http_batch_preserves_order_and_runs_bounded_fanout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let jh = thread::spawn(move || {
        for _ in 0..3 {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("/");
            let body = path.trim_start_matches('/').to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });

    let policy = CapabilityPolicy::with_dirs(
        false, false, true, false, false,
        vec![], vec![],
        vec!["127.0.0.1".to_string()],
        vec![], vec![],
    );
    let mut out = Vec::new();
    let vm = FlowVM::new(policy, &mut out);
    let urls = vec![
        format!("http://127.0.0.1:{}/alpha", addr.port()),
        format!("http://127.0.0.1:{}/beta", addr.port()),
        format!("http://127.0.0.1:{}/gamma", addr.port()),
    ];
    let res = flow::stdlib_ext::http_batch(&vm, &urls, 3);
    let Value::Variant { tag: 0, payload, .. } = res else {
        panic!("expected Ok batch, got {}", res.format_flow());
    };
    let Value::List(items) = payload.as_ref() else {
        panic!("expected List payload");
    };
    assert_eq!(items.len(), 3);
    let bodies: Vec<String> = items
        .iter()
        .map(|it| match it {
            Value::Map(m) => m.get("body").unwrap().format_flow(),
            other => other.format_flow(),
        })
        .collect();
    assert_eq!(bodies, vec!["alpha", "beta", "gamma"]);
    jh.join().unwrap();
}

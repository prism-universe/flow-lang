//! Native Rust integration test suite for Flow v0.6 (runs under both default and `--features full`).

use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::vm::FlowVM;

fn run_with_policy(src: &str, policy: CapabilityPolicy, max_steps: Option<u64>) -> Result<String, flow::error::FlowError> {
    let prog = load_program(src, "<test>")?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let mut out = Vec::<u8>::new();
    let mut vm = FlowVM::new(policy, &mut out);
    vm.result_type_id = result_tid;
    if let Some(steps) = max_steps {
        vm.set_max_steps(steps);
    }
    vm.run(&module)?;
    Ok(String::from_utf8(out).unwrap())
}

fn run(src: &str) -> String {
    run_with_policy(src, CapabilityPolicy::deny_all(), None).expect("program should succeed")
}

#[test]
fn test_contracts_adts_and_pipelines() {
    let out = run(r#"
enum Shape {
  Circle(Int)
  Rect(Int)
}

fn area_proxy(s: Shape) -> Int {
  match s {
    Circle(r) => r * r * 3
    Rect(w) => w * w
  }
}

fn clamp(v: Int, lo: Int, hi: Int) -> Int
  require lo <= hi
  ensure result >= lo && result <= hi
{
  if v < lo { lo } else if v > hi { hi } else { v }
}

print(str(area_proxy(Circle(5))))
print(str(150 |> clamp(0, 100)))
"#);
    assert_eq!(out, "75\n100\n");
}

#[test]
fn test_static_contract_violation_and_fuel_limit() {
    let err = run_with_policy(
        r#"
fn pos(n: Int) -> Int
  require n > 0
{ n }
print(str(pos(-5)))
"#,
        CapabilityPolicy::deny_all(),
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, "C001");

    let fuel = run_with_policy(
        r#"
fn spin(n: Int) -> Int { spin(n + 1) }
print(str(spin(0)))
"#,
        CapabilityPolicy::deny_all(),
        Some(500),
    )
    .unwrap_err();
    assert_eq!(fuel.code, "R007");
}

#[test]
fn test_std_list_additions() {
    let out = run(r#"
import "std/list"
print(str(chunk([1, 2, 3, 4, 5], 2)))
print(str(chunk([1, 2], 0)))
print(str(flatten([[1, 2], [3], [4, 5]])))
print(str(zip([1, 2, 3], [10, 20])))
print(str(find([3, 8, 12], |x| => x > 5)))
print(str(find([1, 2], |x| => x > 9)))
"#);
    assert_eq!(
        out,
        "Ok([[1, 2], [3, 4], [5]])\nErr(chunk size must be positive)\n[1, 2, 3, 4, 5]\n[[1, 10], [2, 20]]\nOk(8)\nErr(No matching element found)\n"
    );
}

#[test]
fn test_std_base64_hex_url_encoding() {
    let out = run(r#"
import "std/base64"
let enc = b64_encode("Flow v0.6!")
print(enc)
print(str(b64_decode(enc)))
let h = hex_encode("hi")
print(h)
print(str(hex_decode(h)))
let u = url_encode("a b&c=1")
print(u)
print(str(url_decode(u)))
"#);
    assert_eq!(out, "RmxvdyB2MC42IQ==\nOk(Flow v0.6!)\n6869\nOk(hi)\na%20b%26c%3D1\nOk(a b&c=1)\n");
}

#[test]
fn test_std_bytes() {
    let out = run(r#"
import "std/bytes"
let bs = bytes_from_str("hello")
let bs2 = bytes_from_str("!")
let all = bytes_concat(bs, bs2)
print(str(bytes_len(all)))
print(str(bytes_to_str(bytes_slice(all, 1, 5))))
print(str(bytes_to_str([300])))
"#);
    assert_eq!(out, "6\nOk(ello)\nErr(Byte out of range 0..=255: 300)\n");
}

#[test]
fn test_std_path() {
    let out = run(r#"
import "std/path"
print(path_join("a/b", "../c/file.fl"))
print(path_ext("/tmp/report.tar.gz"))
print(path_stem("/tmp/report.fl"))
print(path_normalize("x/./y/../z"))
"#);
    assert_eq!(out, "a/c/file.fl\ngz\nreport\nx/z\n");
}

#[test]
fn test_std_url() {
    let out = run(r#"
import "std/url"
import "std/map"
let u = url_parse("https://example.com:8443/api/v1?a=1&b=hello+world#top")
match u {
  Ok(m) => {
    print(str(map_get(m, "scheme")))
    print(str(map_get(m, "host")))
    print(str(map_get(m, "port")))
    print(str(map_get(m, "path")))
  }
  Err(e) => print("ERR:" + e)
}
print(str(url_join("https://example.com/a/b", "../c?k=2")))
match url_query_params("https://example.com?name=Ada+Lovelace&lang=Flow") {
  Ok(q) => print(str(map_get(q, "name")))
  Err(e) => print("ERR:" + e)
}
"#);
    assert_eq!(out, "Ok(https)\nOk(example.com)\nOk(8443)\nOk(/api/v1)\nOk(https://example.com/c?k=2)\nOk(Ada Lovelace)\n");
}

#[test]
fn test_std_template_and_log() {
    let out = run(r#"
import "std/template"
import "std/log"
import "std/map"
import "std/time"
set_mock_clock_ms(1700000000123)
let empty: Map<String, String> = map_new()
let vars = map_set(empty, "name", "<script>alert(1)</script>")
print(render_template("Hello, {{ name }}! {{missing}}", vars))
let f = map_set(empty, "user", "ada")
log_info("login", f)
clear_mock_clock()
"#);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "Hello, &lt;script&gt;alert(1)&lt;/script&gt;! {{missing}}");
    assert_eq!(lines[1], "{\"ts\":\"2023-11-14T22:13:20.123Z\",\"level\":\"INFO\",\"msg\":\"login\",\"user\":\"ada\"}");
}

#[test]
fn test_std_time_iso8601_and_mock_clock() {
    let out = run(r#"
import "std/time"
set_mock_clock_ms(0)
print(format_iso8601(unix_time_ms()))
let t = parse_iso8601("2024-02-29T12:30:45.5Z")
match t {
  Ok(ms) => {
    print(format_iso8601(ms))
    print(format_iso8601(add_seconds(ms, 90)))
    print(str(diff_ms(add_seconds(ms, 5), ms)))
  }
  Err(e) => print("ERR:" + e)
}
print(str(parse_iso8601("2023-02-29T00:00:00Z")))
let tz = match parse_iso8601("2024-01-01T05:30:00+05:30") {
  Ok(v) => v
  Err(_) => 0
}
print(format_iso8601(tz))
"#);
    assert_eq!(
        out,
        "1970-01-01T00:00:00.000Z\n2024-02-29T12:30:45.500Z\n2024-02-29T12:32:15.500Z\n5000\nErr(Invalid calendar date in \"2023-02-29T00:00:00Z\")\n2024-01-01T00:00:00.000Z\n"
    );
}

#[test]
fn test_std_uuid_v4_and_v7() {
    let out = run(r#"
import "std/uuid"
import "std/time"
set_mock_clock_ms(1700000000000)
let a = match uuid_v4() {
  Ok(u) => u
  Err(e) => e
}
let b = match uuid_v4() {
  Ok(u) => u
  Err(e) => e
}
let u7 = match uuid_v7() {
  Ok(u) => u
  Err(e) => e
}
print(a)
print(str(a != b))
print(u7)
"#);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0].len(), 36);
    assert_eq!(&lines[0][14..15], "4");
    assert_eq!(lines[1], "true");
    assert_eq!(lines[2].len(), 36);
    assert_eq!(&lines[2][14..15], "7");
}

#[test]
fn test_capability_manifest_and_deny_by_default() {
    let src = r#"
import "std/fs"
import "std/sqlite"
import "std/wasm"
print(str(read_file("secret.txt")))
print(str(db_query(":memory:", "SELECT 1")))
print(str(wasm_call_i64("m.wasm", "f", [1])))
"#;
    let prog = load_program(src, "<test>").unwrap();
    let (caps, _) = collect_capability_details(&prog);
    assert_eq!(caps, vec!["db.sqlite", "fs.read", "wasm.exec"]);

    let out = run(src);
    assert!(out.contains("Permission denied: fs.read"));
    assert!(out.contains("Permission denied: db.sqlite"));
    assert!(out.contains("Permission denied: wasm.exec"));
}

#[cfg(feature = "regex")]
#[test]
fn test_feature_regex() {
    let out = run(r##"
import "std/regex"
print(str(regex_match("^[0-9]+$", "42")))
print(str(regex_find_all("[0-9]+", "a1 b22")))
print(str(regex_replace("[0-9]+", "v1.2", "#")))
"##);
    assert_eq!(out, "Ok(true)\nOk([1, 22])\nOk(v#.#)\n");
}

#[cfg(feature = "sqlite")]
#[test]
fn test_feature_sqlite_memory_persists() {
    let policy = CapabilityPolicy::deny_all().with_db_dirs(vec![":memory:".to_string()]);
    let out = run_with_policy(
        r#"
import "std/sqlite"
let _ = db_exec(":memory:", "CREATE TABLE t (k TEXT); INSERT INTO t VALUES ('ok');")
print(str(db_query(":memory:", "SELECT k FROM t")))
"#,
        policy,
        None,
    )
    .unwrap();
    assert_eq!(out, "Ok([[k], [ok]])\n");
}

#[cfg(feature = "wasm")]
#[test]
fn test_feature_wasm_exec() {
    let wasm_bytes: [u8; 41] = [
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7e, 0x7e, 0x01, 0x7e,
        0x03, 0x02, 0x01, 0x00,
        0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x7c, 0x0b,
    ];
    let dir = std::env::temp_dir().join("flow_wasm_unit_test");
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join("add.wasm");
    std::fs::write(&file, &wasm_bytes).unwrap();
    let file_str = file.to_string_lossy().replace('\\', "/");
    let dir_str = dir.to_string_lossy().to_string();
    let policy = CapabilityPolicy::deny_all().with_wasm_dirs(vec![dir_str]);
    let src = format!(
        "import \"std/wasm\"\nprint(str(wasm_call_i64(\"{}\", \"add\", [20, 22])))",
        file_str
    );
    let out = run_with_policy(&src, policy, None).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out, "Ok(42)\n");
}

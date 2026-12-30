//! Integration tests for stdlib expansion:
//! std/test, RFC 4180 std/csv, std/json, std/hash (sha512 + hmac_sha256),
//! std/math (sin/cos/log/clamp), std/toml, std/yaml, and capability manifests.

use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::loader::load_program;
use flow::vm::FlowVM;

fn run_with_policy(src: &str, policy: CapabilityPolicy) -> Result<String, flow::error::FlowError> {
    let prog = load_program(src, "<test>")?;
    let mut checker = TypeChecker::new();
    checker.check(&prog)?;
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    let result_tid = enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16;
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(policy, &mut out);
    vm.result_type_id = result_tid;
    vm.run(&module)?;
    Ok(String::from_utf8(out).unwrap())
}

fn run(src: &str) -> String {
    run_with_policy(src, CapabilityPolicy::deny_all()).expect("program should succeed")
}

#[test]
fn test_std_test_assertions() {
    let out = run(r#"
import "std/test"
assert_eq(2 + 2, 4, "math works")
let ok_v: Result<Int, String> = Ok(10)
let err_v: Result<Int, String> = Err("boom")
assert_ok(ok_v, "ok variant")
assert_err(err_v, "err variant")
assert_eq(approx_eq(0.1 + 0.2, 0.3, 0.0001), true, "approx eq")
print("ok")
"#);
    assert_eq!(out.trim(), "ok");

    let err = run_with_policy(
        r#"
import "std/test"
assert_eq(1, 2, "must fail")
"#,
        CapabilityPolicy::deny_all(),
    )
    .unwrap_err();
    assert_eq!(err.code, "R003");
    assert!(err.message.contains("must fail"));
}

#[test]
fn test_std_csv_rfc4180_roundtrip() {
    let out = run(r#"
import "std/csv"
let raw = "name,note,score\n\"Alice, B.\",\"said \"\"hi\"\"\",95\nBob,\"line1\nline2\",88\n"
let rows = match csv_parse(raw) {
  Ok(r) => r
  Err(e) => []
}
assert(len(rows) == 3, "row count")
assert(rows[1][0] == "Alice, B.", "quoted comma")
assert(rows[1][1] == "said \"hi\"", "doubled quote")
assert(rows[2][1] == "line1\nline2", "embedded newline")
let encoded = csv_stringify(rows)
let reparsed = match csv_parse(encoded) {
  Ok(r) => r
  Err(e) => []
}
assert(reparsed == rows, "roundtrip equality")
print("csv-ok")
"#);
    assert_eq!(out.trim(), "csv-ok");

    let bad = run(r#"
import "std/csv"
match csv_parse("\"unterminated") {
  Ok(_) => print("bad")
  Err(_) => print("caught")
}
"#);
    assert_eq!(bad.trim(), "caught");
}

#[test]
fn test_std_json_stringify_and_lists() {
    let out = run(r#"
import "std/json"
import "std/test"
let s = "{\"tags\":[\"ai\",\"rust\"],\"nums\":[1,2,3],\"bad\":[1,\"x\"]}"
let tags = match json_get_list_str(s, "tags") {
  Ok(xs) => xs
  Err(_) => []
}
let nums = match json_get_list_int(s, "nums") {
  Ok(xs) => xs
  Err(_) => []
}
assert_eq(tags, ["ai", "rust"], "tags")
assert_eq(nums, [1, 2, 3], "nums")
assert_err(json_get_list_int(s, "bad"), "mixed list rejected")
assert_eq(json_stringify(nums), "[1,2,3]", "stringify list")
print(json_stringify(tags))
"#);
    assert_eq!(out.trim(), r#"["ai","rust"]"#);
}

#[test]
fn test_std_hash_sha512_and_hmac_sha256() {
    // Known FIPS 180-4 SHA-512("abc") & RFC 4231 HMAC-SHA256 TC2 ("Jefe", "what do ya want for nothing?")
    let out = run(r#"
import "std/hash"
print(sha512("abc"))
print(hmac_sha256("Jefe", "what do ya want for nothing?"))
print(hmac_sha256("secret-key-longer-than-sixty-four-bytes-1234567890-1234567890-1234567890", "hello"))
"#);
    let lines: Vec<&str> = out.trim().lines().collect();
    assert_eq!(
        lines[0],
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(
        lines[1],
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(lines[2].len(), 64);
}

#[test]
fn test_std_math_additions() {
    let out = run(r#"
import "std/math"
import "std/test"
assert(approx_eq(sin(0.0), 0.0, 0.00001), "sin(0)")
assert(approx_eq(cos(0.0), 1.0, 0.00001), "cos(0)")
let l1 = match log(1.0) {
  Ok(v) => v
  Err(_) => -1.0
}
assert(approx_eq(l1, 0.0, 0.00001), "log(1)")
assert_err(log(0.0), "log(0) err")
assert_err(log(-2.0), "log(-2) err")
assert_eq(clamp_int(15, 0, 10), 10, "clamp_int high")
assert_eq(clamp_int(-3, 0, 10), 0, "clamp_int low")
assert_eq(clamp_int(5, 10, 0), 10, "clamp_int inverted bounds never panics")
assert(approx_eq(clamp_float(1.5, 0.0, 1.0), 1.0, 0.00001), "clamp_float")
print("math-ok")
"#);
    assert_eq!(out.trim(), "math-ok");
}

#[test]
fn test_std_toml_and_yaml() {
    let out = run(r##"
import "std/toml"
import "std/yaml"
import "std/map"
import "std/test"

let t = "# comment\nname = \"flow\"\n[server]\nport = 8080 # inline\n"
assert_eq(toml_get_str(t, "name"), Ok("flow"), "toml root str")
assert_eq(toml_get_int(t, "server.port"), Ok(8080), "toml section int")

let y = "---\napp: flow\ndb:\n  host: \"localhost\"\n  port: 5432\n"
let ym = match yaml_parse(y) {
  Ok(m) => m
  Err(_) => map_new()
}
assert_eq(map_get(ym, "app"), Ok("flow"), "yaml app")
assert_eq(map_get(ym, "db.host"), Ok("localhost"), "yaml nested host")
assert_eq(map_get(ym, "db.port"), Ok("5432"), "yaml nested port")
let ys = yaml_stringify(ym)
let ym2 = match yaml_parse(ys) {
  Ok(m) => m
  Err(_) => map_new()
}
assert_eq(ym2, ym, "yaml roundtrip")
print("cfg-ok")
"##);
    assert_eq!(out.trim(), "cfg-ok");
}

#[test]
fn test_db_params_capability_manifest() {
    let src = r#"
import "std/sqlite"
let _ = db_exec_params(":memory:", "CREATE TABLE t(a TEXT)", [])
let _ = db_query_params(":memory:", "SELECT a FROM t WHERE a = ?", ["x"])
"#;
    let prog = load_program(src, "<test>").unwrap();
    let (caps, _) = collect_capability_details(&prog);
    assert!(caps.contains(&"db.sqlite".to_string()), "caps were: {:?}", caps);
}

#[cfg(feature = "regex")]
#[test]
fn test_regex_captures_feature() {
    let out = run(r#"
import "std/regex"
import "std/test"
let caps = match regex_captures("(\\w+)=(\\d+)", "count=42") {
  Ok(c) => c
  Err(_) => []
}
assert_eq(caps, ["count=42", "count", "42"], "captures")
print("regex-cap-ok")
"#);
    assert_eq!(out.trim(), "regex-cap-ok");
}

#[cfg(feature = "sqlite")]
#[test]
fn test_sqlite_parameterized_queries_prevent_injection() {
    let out = run_with_policy(
        r#"
import "std/sqlite"
import "std/test"
assert_ok(db_exec(":memory:", "CREATE TABLE users (name TEXT)"), "create")
assert_ok(db_exec_params(":memory:", "INSERT INTO users (name) VALUES (?)", ["alice"]), "insert alice")
let evil = "' OR '1'='1"
let rows = match db_query_params(":memory:", "SELECT name FROM users WHERE name = ?", [evil]) {
  Ok(r) => r
  Err(_) => []
}
assert_eq(len(rows), 1, "only header row; injection blocked")
let rows2 = match db_query_params(":memory:", "SELECT name FROM users WHERE name = ?", ["alice"]) {
  Ok(r) => r
  Err(_) => []
}
assert_eq(len(rows2), 2, "header + alice")
assert_eq(rows2[1][0], "alice", "row value")
print("sqlite-param-ok")
"#,
        CapabilityPolicy::allow_all(),
    )
    .unwrap();
    assert_eq!(out.trim(), "sqlite-param-ok");
}

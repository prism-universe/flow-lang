//! End-to-end tests for flow map, flow deps, flow bench, assert_snapshot,
//! --virtual-env mocks, verified contract counterexamples, and flow test --fuzz.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_flow")
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("flow_super_{}", name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn test_flow_map_and_deps() {
    let dir = temp_dir("map_deps");
    let f = dir.join("svc.fl");
    fs::write(
        &f,
        r#"
type Item { name: String }
enum Status { OkS, BadS }

fn leaf(x: Int) -> Int
  require x >= 0
  ensure result >= 0
{
  x + 1
}

fn mid(x: Int) -> Int {
  leaf(x) * 2
}

fn top(x: Int) -> Int {
  mid(x) + 1
}

test "top works" {
  assert(top(2) == 7, "ok")
}
"#,
    )
    .unwrap();

    let map_out = Command::new(bin())
        .args(["map", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(map_out.status.code(), Some(0));
    let mj = String::from_utf8_lossy(&map_out.stdout);
    assert!(mj.contains("\"Item\""), "got: {}", mj);
    assert!(mj.contains("\"Status\""), "got: {}", mj);
    assert!(mj.contains("\"leaf\""), "got: {}", mj);

    let deps_out = Command::new(bin())
        .args(["deps", "leaf", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(deps_out.status.code(), Some(0));
    let dj = String::from_utf8_lossy(&deps_out.stdout);
    assert!(dj.contains("\"mid\""), "got: {}", dj);
    assert!(dj.contains("\"top\""), "got: {}", dj);
    assert!(dj.contains("\"top works\""), "got: {}", dj);
}

#[test]
fn test_flow_bench_deterministic_fuel() {
    let dir = temp_dir("bench");
    let f = dir.join("b.fl");
    fs::write(
        &f,
        "fn sum_acc(n: Int, acc: Int) -> Int {\n  if n <= 0 { acc } else { sum_acc(n - 1, acc + n) }\n}\n",
    )
    .unwrap();

    let r1 = Command::new(bin())
        .args(["bench", f.to_str().unwrap(), "--fn=sum_acc", "--arg=[50,0]", "--iters=5", "--json"])
        .output()
        .unwrap();
    let r2 = Command::new(bin())
        .args(["bench", f.to_str().unwrap(), "--fn=sum_acc", "--arg=[50,0]", "--iters=5", "--json"])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(0));
    assert_eq!(r2.status.code(), Some(0));
    let j1 = String::from_utf8_lossy(&r1.stdout);
    let j2 = String::from_utf8_lossy(&r2.stdout);
    let fuel1 = j1.split("\"fuel_steps\":").nth(1).unwrap().split(',').next().unwrap();
    let fuel2 = j2.split("\"fuel_steps\":").nth(1).unwrap().split(',').next().unwrap();
    assert_eq!(fuel1, fuel2, "fuel must be deterministic: {} vs {}", j1, j2);
    assert!(fuel1.parse::<u64>().unwrap() > 0);
}

#[test]
fn test_assert_snapshot_and_update_snapshots() {
    let dir = temp_dir("snapshots");
    let f = dir.join("snap_t.fl");
    fs::write(
        &f,
        "import \"std/test\"\ntest \"golden\" {\n  assert_snapshot(\"greeting\", \"hello flow\")\n}\n",
    )
    .unwrap();

    // First run creates snapshot and passes
    let r1 = Command::new(bin()).args(["test", f.to_str().unwrap()]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0), "stdout: {}", String::from_utf8_lossy(&r1.stdout));
    assert!(dir.join("__snapshots__").join("snap_t").join("greeting.snap").is_file());

    // Change value -> mismatch fails with exit 1
    fs::write(
        &f,
        "import \"std/test\"\ntest \"golden\" {\n  assert_snapshot(\"greeting\", \"hello v2\")\n}\n",
    )
    .unwrap();
    let r2 = Command::new(bin()).args(["test", f.to_str().unwrap()]).output().unwrap();
    assert_eq!(r2.status.code(), Some(1));

    // --update-snapshots accepts new golden value and passes
    let r3 = Command::new(bin())
        .args(["test", f.to_str().unwrap(), "--update-snapshots"])
        .output()
        .unwrap();
    assert_eq!(r3.status.code(), Some(0));
    let snap = fs::read_to_string(dir.join("__snapshots__").join("snap_t").join("greeting.snap")).unwrap();
    assert_eq!(snap, "hello v2");
}

#[test]
fn test_virtual_env_mocks_isolate_fs_and_env() {
    let dir = temp_dir("venv");
    fs::write(
        dir.join("flow.toml"),
        r#"
[sandbox]
max_steps = 500000

[test.mocks.fs]
"config.txt" = "mocked-config-value"

[test.mocks.env]
API_MODE = "staging"
"#,
    )
    .unwrap();

    let f = dir.join("venv_t.fl");
    fs::write(
        &f,
        r#"
import "std/fs"
import "std/env"
import "std/test"

test "virtual env works without touching disk" {
  assert_eq(read_file("config.txt"), Ok("mocked-config-value"), "mocked read")
  assert_eq(env_get("API_MODE"), Ok("staging"), "mocked env")
  let _ = write_file("temp.txt", "in-memory")
  assert_eq(read_file("temp.txt"), Ok("in-memory"), "in-mem write")
  assert_err(read_file("missing.txt"), "unmocked read returns Err")
}
"#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["test", f.to_str().unwrap(), "--virtual-env"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "out: {}", String::from_utf8_lossy(&out.stdout));
    // Must never have created temp.txt on the real filesystem!
    assert!(!dir.join("temp.txt").exists());
}

#[test]
fn test_verify_counterexample_witness_and_fuzz_shrinking() {
    let dir = temp_dir("fuzz");
    let buggy = dir.join("buggy.fl");
    fs::write(
        &buggy,
        r#"
fn buggy_abs(x: Int) -> Int
  ensure result >= 0
{
  if x < -5 { -x } else { x }
}
"#,
    )
    .unwrap();

    // Verify emits a concrete verified counterexample witness in JSON!
    let v = Command::new(bin())
        .args(["verify", buggy.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(v.status.code(), Some(0));
    let vj = String::from_utf8_lossy(&v.stdout);
    assert!(vj.contains("\"counterexamples\":[{"), "expected witness in {}", vj);
    assert!(vj.contains("\"buggy_abs\""), "got: {}", vj);
    assert!(vj.contains("\"C002\""), "got: {}", vj);

    // Fuzz shrinks failing input down to -1 (smallest int where x >= -5 and x < 0!) and prints regression test
    let fz = Command::new(bin())
        .args(["test", buggy.to_str().unwrap(), "--fuzz", "--fuzz-iters=100", "--seed=7"])
        .output()
        .unwrap();
    assert_eq!(fz.status.code(), Some(1));
    let fout = String::from_utf8_lossy(&fz.stdout);
    assert!(fout.contains("FUZZ FAIL"), "got: {}", fout);
    assert!(fout.contains("buggy_abs(-1)"), "expected shrunken witness -1, got: {}", fout);
    assert!(fout.contains("test \"buggy_abs_regression_c002\""), "got: {}", fout);
}

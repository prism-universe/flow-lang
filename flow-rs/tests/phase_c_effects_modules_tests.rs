//! Integration tests for Phase C: transitive effect inference & aliased module namespaces.

use std::fs;
use std::process::Command;

use flow::capabilities::CapabilityPolicy;
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::effects::infer_effects;
use flow::fmt::format_program;
use flow::loader::load_program;
use flow::parser::Parser;
use flow::lexer::Lexer;
use flow::vm::FlowVM;

#[test]
fn test_transitive_and_hof_effect_inference() {
    let src = r#"
import "std/fs"
import "std/env"
import "std/time"

extern fn ext_score(s: String) -> Result<Float, String>

fn pure_math(a: Int, b: Int) -> Int {
  a * b + 1
}

fn shadow_print(print: Int) -> Int {
  print + 10
}

fn load_cfg(p: String) -> Result<String, String> {
  read_file(p)
}

fn transitive_caller(p: String) -> Result<String, String> {
  load_cfg(p)
}

fn hof_escape(paths: List<String>) -> List<Result<String, String>> {
  paths |> map(read_file)
}

fn mixed_effects() -> String {
  let _ = unix_time_ms()
  let _ = env_get("MODE")
  let _ = ext_score("hi")
  "ok"
}
"#;
    let prog = load_program(src, "<effects>").unwrap();
    let effs = infer_effects(&prog);

    assert!(effs["pure_math"].is_empty(), "pure_math must be pure: {:?}", effs["pure_math"]);
    assert!(effs["shadow_print"].is_empty(), "shadowed param must stay pure: {:?}", effs["shadow_print"]);
    assert_eq!(effs["load_cfg"], vec!["fs.read"]);
    assert_eq!(effs["transitive_caller"], vec!["fs.read"]);
    assert_eq!(effs["hof_escape"], vec!["fs.read"]);
    assert_eq!(effs["mixed_effects"], vec!["clock", "env.read", "ffi.call"]);
    assert_eq!(effs["ext_score"], vec!["ffi.call"]);
}

#[test]
fn test_mutual_recursion_effect_propagation_terminates() {
    let src = r#"
import "std/env"
fn ping(n: Int) -> String {
  if n <= 0 { "done" } else { pong(n - 1) }
}
fn pong(n: Int) -> String {
  let _ = env_get("PING")
  ping(n - 1)
}
"#;
    let prog = load_program(src, "<mutual>").unwrap();
    let effs = infer_effects(&prog);
    assert_eq!(effs["ping"], vec!["env.read"]);
    assert_eq!(effs["pong"], vec!["env.read"]);
}

#[test]
fn test_aliased_module_imports_avoid_name_collisions() {
    let tmp = std::env::temp_dir().join("flow_phase_c_mods");
    let _ = fs::create_dir_all(&tmp);
    let mod_a = tmp.join("a.fl");
    let mod_b = tmp.join("b.fl");
    let entry = tmp.join("main.fl");

    fs::write(
        &mod_a,
        r#"
type BoxVal { v: Int }
let base = 100
fn helper(x: Int) -> Int {
  let b = BoxVal { v: x }
  b.v + base
}
"#,
    )
    .unwrap();
    fs::write(
        &mod_b,
        r#"
type BoxVal { v: Int }
let base = 200
fn helper(x: Int) -> Int {
  let b = BoxVal { v: x }
  b.v + base
}
"#,
    )
    .unwrap();
    let main_src = r#"
import "./a.fl" as alpha
import "./b.fl" as beta
print(str(alpha.helper(5)) + "," + str(beta.helper(7)) + "," + str(alpha.base))
"#;
    fs::write(&entry, main_src).unwrap();

    // Formatter must preserve `as alias` syntax!
    let toks = Lexer::new(main_src, "main.fl").tokenize().unwrap();
    let raw_ast = Parser::new(toks).parse().unwrap();
    let formatted = format_program(&raw_ast);
    assert!(formatted.contains("import \"./a.fl\" as alpha"), "got:\n{}", formatted);

    // Must load, check, compile, and run without T004 collision!
    let prog = load_program(main_src, entry.to_str().unwrap()).unwrap();
    let mut checker = TypeChecker::new();
    checker.check(&prog).unwrap();
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields)
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.run(&module).unwrap();
    assert_eq!(String::from_utf8(out).unwrap().trim(), "105,207,100");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_cli_inspect_and_verify_expose_function_effects() {
    let tmp = std::env::temp_dir().join("flow_phase_c_cli");
    let _ = fs::create_dir_all(&tmp);
    let script = tmp.join("eff.fl");
    fs::write(
        &script,
        r#"
import "std/fs"
fn pure_fn(x: Int) -> Int { x + 1 }
fn reader_fn(p: String) -> Result<String, String> { read_file(p) }
"#,
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_flow");

    let r_insp = Command::new(bin)
        .args(["inspect", "--json", script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(r_insp.status.success(), "{}", String::from_utf8_lossy(&r_insp.stderr));
    let insp = String::from_utf8_lossy(&r_insp.stdout);
    assert!(insp.contains("\"pure\":true"), "{}", insp);
    assert!(insp.contains("\"effects\":[\"fs.read\"]"), "{}", insp);

    let r_ver = Command::new(bin)
        .args(["verify", "--json", script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(r_ver.status.success(), "{}", String::from_utf8_lossy(&r_ver.stderr));
    let ver = String::from_utf8_lossy(&r_ver.stdout);
    assert!(ver.contains("\"function_effects\":"), "{}", ver);
    assert!(ver.contains("\"pure_fn\":[]"), "{}", ver);
    assert!(ver.contains("\"reader_fn\":[\"fs.read\"]"), "{}", ver);

    let _ = fs::remove_dir_all(&tmp);
}

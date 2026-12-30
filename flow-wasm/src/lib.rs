//! Zero-dependency C-ABI WebAssembly bindings for the Flow Browser Playground.
//! No `wasm-bindgen`, no external crates — pure Rust `std` + `flow-rs`.

use std::sync::Mutex;

use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::error::{json_escape, FlowError};
use flow::fmt::format_program;
use flow::lexer::Lexer;
use flow::loader::load_program;
use flow::parser::Parser;
use flow::vm::FlowVM;

static LAST_RESULT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn store_json(s: String) {
    if let Ok(mut buf) = LAST_RESULT.lock() {
        *buf = s.into_bytes();
    }
}

fn read_utf8(ptr: *const u8, len: usize) -> String {
    if ptr.is_null() || len == 0 {
        return String::new();
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf8_lossy(slice).into_owned()
}

fn json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(","))
}

fn proofs_json(checker: &TypeChecker) -> String {
    let items: Vec<String> = checker
        .contract_proofs
        .iter()
        .map(|p| {
            format!(
                "{{\"fn\":{},\"kind\":{},\"status\":{}}}",
                json_escape(&p.fn_name),
                json_escape(&p.kind),
                json_escape(p.status)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn compute_result_tid(checker: &TypeChecker) -> u16 {
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16
}

fn err_json(err: &FlowError, stdout: Option<&str>) -> String {
    match stdout {
        Some(out) => format!(
            "{{\"ok\":false,\"stdout\":{},\"error\":{}}}",
            json_escape(out),
            err.to_json()
        ),
        None => format!("{{\"ok\":false,\"error\":{}}}", err.to_json()),
    }
}

#[no_mangle]
pub extern "C" fn flow_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn flow_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, 0, len);
        }
    }
}

#[no_mangle]
pub extern "C" fn flow_result_ptr() -> *const u8 {
    LAST_RESULT.lock().map(|b| b.as_ptr()).unwrap_or(std::ptr::null())
}

#[no_mangle]
pub extern "C" fn flow_result_len() -> usize {
    LAST_RESULT.lock().map(|b| b.len()).unwrap_or(0)
}

/// Runs Flow source in a deny-by-default sandbox with fuel limit `max_steps` and clock `now_ms`.
#[no_mangle]
pub extern "C" fn flow_run(ptr: *const u8, len: usize, max_steps: u32, now_ms: f64) {
    let src = read_utf8(ptr, len);
    let prog = match load_program(&src, "playground.fl") {
        Ok(p) => p,
        Err(e) => {
            store_json(err_json(&e, None));
            return;
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(e) = checker.check(&prog) {
        store_json(err_json(&e, None));
        return;
    }
    let (caps, ffi) = collect_capability_details(&prog);
    let result_tid = compute_result_tid(&checker);
    let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone()).compile(&prog);

    let mut out = Vec::<u8>::new();
    let mut vm = FlowVM::new(CapabilityPolicy::deny_all(), &mut out);
    vm.result_type_id = result_tid;
    vm.mock_clock_ms = Some(now_ms as i64);
    vm.set_max_steps(if max_steps == 0 { 200_000 } else { max_steps as u64 });

    match vm.run(&module) {
        Ok(val) => {
            let stdout_str = String::from_utf8_lossy(&out).into_owned();
            let proven = checker.contract_proofs.iter().filter(|p| p.status == "proven").count();
            let runtime = checker.contract_proofs.iter().filter(|p| p.status == "runtime").count();
            store_json(format!(
                "{{\"ok\":true,\"stdout\":{},\"value\":{},\"required_capabilities\":{},\"required_ffi\":{},\"contracts\":{{\"proven\":{},\"runtime\":{},\"proofs\":{}}}}}",
                json_escape(&stdout_str),
                json_escape(&val.format_flow()),
                json_str_array(&caps),
                json_str_array(&ffi),
                proven,
                runtime,
                proofs_json(&checker)
            ));
        }
        Err(e) => {
            let stdout_str = String::from_utf8_lossy(&out).into_owned();
            store_json(err_json(&e, Some(&stdout_str)));
        }
    }
}

/// Checks types, contract proofs, and required capabilities without executing.
#[no_mangle]
pub extern "C" fn flow_verify(ptr: *const u8, len: usize) {
    let src = read_utf8(ptr, len);
    let prog = match load_program(&src, "playground.fl") {
        Ok(p) => p,
        Err(e) => {
            store_json(err_json(&e, None));
            return;
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(e) = checker.check(&prog) {
        store_json(err_json(&e, None));
        return;
    }
    let (caps, ffi) = collect_capability_details(&prog);
    let proven = checker.contract_proofs.iter().filter(|p| p.status == "proven").count();
    let runtime = checker.contract_proofs.iter().filter(|p| p.status == "runtime").count();
    store_json(format!(
        "{{\"ok\":true,\"required_capabilities\":{},\"required_ffi\":{},\"contracts\":{{\"proven\":{},\"runtime\":{},\"proofs\":{}}}}}",
        json_str_array(&caps),
        json_str_array(&ffi),
        proven,
        runtime,
        proofs_json(&checker)
    ));
}

/// Formats Flow source using the canonical formatter.
#[no_mangle]
pub extern "C" fn flow_fmt(ptr: *const u8, len: usize) {
    let src = read_utf8(ptr, len);
    let res = Lexer::new(&src, "playground.fl")
        .tokenize()
        .and_then(|t| Parser::new(t).parse())
        .map(|p| format_program(&p));
    match res {
        Ok(formatted) => store_json(format!("{{\"ok\":true,\"formatted\":{}}}", json_escape(&formatted))),
        Err(e) => store_json(err_json(&e, None)),
    }
}

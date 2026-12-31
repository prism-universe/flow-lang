//! Zero-dependency C-ABI WebAssembly bindings for the Flow Browser Playground.
//! No `wasm-bindgen`, no external crates — pure Rust `std` + `flow-rs`.

use std::sync::Mutex;

use flow::ast::TopItem;
use flow::bytecode::disassemble;
use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::error::{json_escape, FlowError};
use flow::fmt::format_program;
use flow::lexer::Lexer;
use flow::loader::load_program;
use flow::parser::Parser;
use flow::stdlib::sha256_hex;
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

fn err_json_with_hash(phase: &str, source_sha256: &str, err: &FlowError, stdout: Option<&str>) -> String {
    match stdout {
        Some(out) => format!(
            "{{\"ok\":false,\"phase\":{},\"source_sha256\":{},\"stdout\":{},\"error\":{}}}",
            json_escape(phase),
            json_escape(source_sha256),
            json_escape(out),
            err.to_json()
        ),
        None => format!(
            "{{\"ok\":false,\"phase\":{},\"source_sha256\":{},\"error\":{}}}",
            json_escape(phase),
            json_escape(source_sha256),
            err.to_json()
        ),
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
    let src_hash = sha256_hex(src.as_bytes());
    let prog = match load_program(&src, "playground.fl") {
        Ok(p) => p,
        Err(e) => {
            store_json(err_json_with_hash("verify", &src_hash, &e, None));
            return;
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(e) = checker.check(&prog) {
        store_json(err_json_with_hash("verify", &src_hash, &e, None));
        return;
    }
    let (caps, ffi) = collect_capability_details(&prog);
    let result_tid = compute_result_tid(&checker);
    let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);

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
                "{{\"ok\":true,\"phase\":\"run\",\"source_sha256\":{},\"stdout\":{},\"value\":{},\"required_capabilities\":{},\"required_ffi\":{},\"contracts\":{{\"proven\":{},\"runtime\":{},\"proofs\":{}}}}}",
                json_escape(&src_hash),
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
            store_json(err_json_with_hash("run", &src_hash, &e, Some(&stdout_str)));
        }
    }
}

/// Checks types, contract proofs, and required capabilities without executing.
#[no_mangle]
pub extern "C" fn flow_verify(ptr: *const u8, len: usize) {
    let src = read_utf8(ptr, len);
    let src_hash = sha256_hex(src.as_bytes());
    let prog = match load_program(&src, "playground.fl") {
        Ok(p) => p,
        Err(e) => {
            store_json(err_json_with_hash("verify", &src_hash, &e, None));
            return;
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(e) = checker.check(&prog) {
        store_json(err_json_with_hash("verify", &src_hash, &e, None));
        return;
    }
    let (caps, ffi) = collect_capability_details(&prog);
    let proven = checker.contract_proofs.iter().filter(|p| p.status == "proven").count();
    let runtime = checker.contract_proofs.iter().filter(|p| p.status == "runtime").count();
    store_json(format!(
        "{{\"ok\":true,\"phase\":\"verify\",\"source_sha256\":{},\"required_capabilities\":{},\"required_ffi\":{},\"contracts\":{{\"proven\":{},\"runtime\":{},\"proofs\":{}}}}}",
        json_escape(&src_hash),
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
    let src_hash = sha256_hex(src.as_bytes());
    let res = Lexer::new(&src, "playground.fl")
        .tokenize()
        .and_then(|t| Parser::new(t).parse())
        .map(|p| format_program(&p));
    match res {
        Ok(formatted) => store_json(format!("{{\"ok\":true,\"formatted\":{}}}", json_escape(&formatted))),
        Err(e) => store_json(err_json_with_hash("fmt", &src_hash, &e, None)),
    }
}

/// Disassembles compiled bytecode for the Flow source.
#[no_mangle]
pub extern "C" fn flow_dis(ptr: *const u8, len: usize) {
    let src = read_utf8(ptr, len);
    let src_hash = sha256_hex(src.as_bytes());
    let prog = match load_program(&src, "playground.fl") {
        Ok(p) => p,
        Err(e) => {
            store_json(err_json_with_hash("verify", &src_hash, &e, None));
            return;
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(e) = checker.check(&prog) {
        store_json(err_json_with_hash("verify", &src_hash, &e, None));
        return;
    }
    let module = BytecodeCompiler::new(checker.variant_infos, checker.record_fields).compile(&prog);
    let text = disassemble(&module.main_code, 0);
    store_json(format!("{{\"ok\":true,\"disassembly\":{}}}", json_escape(&text)));
}

/// Exports full static schema (types, enums, functions, externs, tests, std modules, caps, proofs).
#[no_mangle]
pub extern "C" fn flow_inspect(ptr: *const u8, len: usize) {
    let src = read_utf8(ptr, len);
    let src_hash = sha256_hex(src.as_bytes());
    let prog = match load_program(&src, "playground.fl") {
        Ok(p) => p,
        Err(e) => {
            store_json(err_json_with_hash("verify", &src_hash, &e, None));
            return;
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(e) = checker.check(&prog) {
        store_json(err_json_with_hash("verify", &src_hash, &e, None));
        return;
    }
    let (caps, ffi) = collect_capability_details(&prog);
    let mut std_mods = checker.imported_std_modules.clone();
    std_mods.sort();
    std_mods.dedup();

    let mut types_json = Vec::new();
    let mut enums_json = Vec::new();
    let mut fns_json = Vec::new();
    let mut externs_json = Vec::new();
    let mut tests_json = Vec::new();

    for item in &prog.items {
        match item {
            TopItem::Type(td) => {
                let mut fnames: Vec<&String> = checker.record_fields[&td.name].keys().collect();
                fnames.sort();
                let fs: Vec<String> = fnames
                    .iter()
                    .map(|k| format!("{}:{}", json_escape(k), json_escape(&checker.record_fields[&td.name][*k].to_string())))
                    .collect();
                types_json.push(format!("{{\"name\":{},\"fields\":{{{}}}}}", json_escape(&td.name), fs.join(",")));
            }
            TopItem::Enum(ed) => {
                let tps = json_str_array(&ed.type_params);
                let vs: Vec<String> = ed
                    .variants
                    .iter()
                    .map(|v| {
                        let pt = checker.enum_defs[&ed.name].variant_map[&v.name]
                            .payload_type
                            .as_ref()
                            .map(|t| json_escape(&t.to_string()))
                            .unwrap_or_else(|| "null".to_string());
                        format!("{{\"name\":{},\"payload\":{}}}", json_escape(&v.name), pt)
                    })
                    .collect();
                enums_json.push(format!(
                    "{{\"name\":{},\"type_params\":{},\"variants\":[{}]}}",
                    json_escape(&ed.name),
                    tps,
                    vs.join(",")
                ));
            }
            TopItem::Fn(f) => {
                let (ptypes, ret) = &checker.fn_sigs[&f.name];
                let ps: Vec<String> = f
                    .params
                    .iter()
                    .zip(ptypes.iter())
                    .map(|(p, t)| format!("{{\"name\":{},\"type\":{}}}", json_escape(&p.name), json_escape(&t.to_string())))
                    .collect();
                let cs: Vec<String> = f.contracts.iter().map(|c| c.kind.clone()).collect();
                fns_json.push(format!(
                    "{{\"name\":{},\"params\":[{}],\"return_type\":{},\"contracts\":{}}}",
                    json_escape(&f.name),
                    ps.join(","),
                    json_escape(&ret.to_string()),
                    json_str_array(&cs)
                ));
            }
            TopItem::ExternFn(ext) => {
                let (ptypes, ret) = &checker.fn_sigs[&ext.name];
                let ps: Vec<String> = ext
                    .params
                    .iter()
                    .zip(ptypes.iter())
                    .map(|(p, t)| format!("{{\"name\":{},\"type\":{}}}", json_escape(&p.name), json_escape(&t.to_string())))
                    .collect();
                let bind = ext.binding.as_deref().map(json_escape).unwrap_or_else(|| "null".to_string());
                externs_json.push(format!(
                    "{{\"name\":{},\"binding\":{},\"params\":[{}],\"return_type\":{}}}",
                    json_escape(&ext.name),
                    bind,
                    ps.join(","),
                    json_escape(&ret.to_string())
                ));
            }
            TopItem::Test(t) => tests_json.push(t.name.clone()),
            _ => {}
        }
    }

    store_json(format!(
        "{{\"ok\":true,\"types\":[{}],\"enums\":[{}],\"functions\":[{}],\"externs\":[{}],\"tests\":{},\"std_modules\":{},\"required_capabilities\":{},\"required_ffi\":{},\"contract_proofs\":{}}}",
        types_json.join(","),
        enums_json.join(","),
        fns_json.join(","),
        externs_json.join(","),
        json_str_array(&tests_json),
        json_str_array(&std_mods),
        json_str_array(&caps),
        json_str_array(&ffi),
        proofs_json(&checker)
    ));
}

//! PyO3 Python bindings for Flow (`import flow_lang`).
//! Runs sandboxed, contract-verified Flow code in-process at Rust speed with Python `host_fns`.

use std::collections::BTreeMap;
use std::rc::Rc;

use flow::ast::TopItem;
use flow::capabilities::{collect_capability_details, CapabilityPolicy};
use flow::checker::TypeChecker;
use flow::compiler::BytecodeCompiler;
use flow::error::{FlowError, SourceSpan};
use flow::interop::ExternAdapterSpec;
use flow::loader::load_program;
use flow::stdlib_ext;
use flow::types::FlowType;
use flow::vm::{FlowVM, HostCallback, Value};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};

fn compute_result_tid(checker: &TypeChecker) -> u16 {
    let mut enum_names: Vec<String> = checker.variant_infos.values().map(|v| v.enum_name.clone()).collect();
    enum_names.sort();
    enum_names.dedup();
    enum_names.iter().position(|n| n == "Result").unwrap_or(0) as u16
}

fn error_to_py_dict<'py>(py: Python<'py>, err: &FlowError) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("kind", err.kind)?;
    d.set_item("code", err.code)?;
    d.set_item("message", &err.message)?;
    match &err.span {
        Some(s) => {
            let sd = PyDict::new(py);
            sd.set_item("file", &s.file)?;
            sd.set_item("line", s.line)?;
            sd.set_item("col", s.col)?;
            sd.set_item("end_line", s.end_line)?;
            sd.set_item("end_col", s.end_col)?;
            d.set_item("span", sd)?;
        }
        None => d.set_item("span", py.None())?,
    }
    d.set_item("hint", err.hint.as_deref())?;
    d.set_item("replacement", err.replacement.as_deref())?;
    Ok(d)
}

fn value_to_py<'py>(py: Python<'py>, val: &Value) -> PyResult<Py<PyAny>> {
    Ok(match val {
        Value::Unit => py.None(),
        Value::Bool(b) => PyBool::new(py, *b).to_owned().into_any().unbind(),
        Value::Int(i) => PyInt::new(py, *i).into_any().unbind(),
        Value::Float(f) => PyFloat::new(py, *f).into_any().unbind(),
        Value::Str(s) => PyString::new(py, s).into_any().unbind(),
        Value::List(xs) => {
            let items: Vec<Py<PyAny>> = xs.iter().map(|v| value_to_py(py, v)).collect::<PyResult<_>>()?;
            PyList::new(py, items)?.into_any().unbind()
        }
        Value::Map(m) => {
            let d = PyDict::new(py);
            for (k, v) in m {
                d.set_item(k, value_to_py(py, v)?)?;
            }
            d.into_any().unbind()
        }
        Value::Record(r) => {
            let d = PyDict::new(py);
            d.set_item("__type__", r.type_name.as_ref())?;
            for (k, v) in r.field_names.iter().zip(r.fields.iter()) {
                d.set_item(k, value_to_py(py, v)?)?;
            }
            d.into_any().unbind()
        }
        Value::Variant { tag_name, payload, .. } => {
            let d = PyDict::new(py);
            d.set_item("tag", tag_name.as_ref())?;
            d.set_item("payload", value_to_py(py, payload)?)?;
            d.into_any().unbind()
        }
        Value::Closure(c) => PyString::new(py, &format!("<fn {}>", c.code.name)).into_any().unbind(),
        Value::Builtin(n) => PyString::new(py, &format!("<builtin {}>", n)).into_any().unbind(),
        Value::Extern(e) => PyString::new(py, &format!("<extern {}>", e.name)).into_any().unbind(),
    })
}

/// Strictly validates & converts a Python return value against a declared FlowType.
/// IMPORTANT: Checks `PyBool` BEFORE `PyInt` because Python `bool` is a subclass of `int`.
fn py_to_value(obj: &Bound<'_, PyAny>, expected: &FlowType, result_tid: u16) -> Result<Value, String> {
    match expected {
        FlowType::Unit => {
            if obj.is_none() {
                Ok(Value::Unit)
            } else {
                Err(format!("Expected None for Unit, got {}", obj.get_type().name().map(|n| n.to_string()).unwrap_or_default()))
            }
        }
        FlowType::Bool => {
            if obj.is_instance_of::<PyBool>() {
                let b = obj.extract::<bool>().map_err(|e| e.to_string())?;
                Ok(Value::Bool(b))
            } else {
                Err(format!("Expected bool, got {}", obj.get_type().name().map(|n| n.to_string()).unwrap_or_default()))
            }
        }
        FlowType::Int => {
            // Check bool FIRST so True/False never slips into Int!
            if obj.is_instance_of::<PyBool>() {
                return Err("Expected int (not bool) for Flow Int".to_string());
            }
            if obj.is_instance_of::<PyInt>() {
                let i = obj.extract::<i64>().map_err(|e| e.to_string())?;
                Ok(Value::Int(i))
            } else {
                Err(format!("Expected int, got {}", obj.get_type().name().map(|n| n.to_string()).unwrap_or_default()))
            }
        }
        FlowType::Float => {
            if obj.is_instance_of::<PyBool>() {
                return Err("Expected float (not bool) for Flow Float".to_string());
            }
            if obj.is_instance_of::<PyFloat>() || obj.is_instance_of::<PyInt>() {
                let f = obj.extract::<f64>().map_err(|e| e.to_string())?;
                Ok(Value::Float(f))
            } else {
                Err(format!("Expected float, got {}", obj.get_type().name().map(|n| n.to_string()).unwrap_or_default()))
            }
        }
        FlowType::Str => {
            if obj.is_instance_of::<PyString>() {
                let s = obj.extract::<String>().map_err(|e| e.to_string())?;
                Ok(Value::Str(s))
            } else {
                Err(format!("Expected str, got {}", obj.get_type().name().map(|n| n.to_string()).unwrap_or_default()))
            }
        }
        FlowType::List(el_ty) => {
            if let Ok(list) = obj.cast::<PyList>() {
                let mut out = Vec::with_capacity(list.len());
                for item in list.iter() {
                    out.push(py_to_value(&item, el_ty, result_tid)?);
                }
                Ok(Value::List(out))
            } else {
                Err(format!("Expected list for {}, got {}", expected, obj.get_type().name().map(|n| n.to_string()).unwrap_or_default()))
            }
        }
        FlowType::Map(val_ty) => {
            if let Ok(dict) = obj.cast::<PyDict>() {
                let mut map = BTreeMap::new();
                for (k, v) in dict.iter() {
                    if !k.is_instance_of::<PyString>() {
                        return Err("Map keys must be str".to_string());
                    }
                    let ks = k.extract::<String>().map_err(|e| e.to_string())?;
                    map.insert(ks, py_to_value(&v, val_ty, result_tid)?);
                }
                Ok(Value::Map(map))
            } else {
                Err(format!("Expected dict for {}", expected))
            }
        }
        FlowType::Enum { name, type_args } if name == "Result" && type_args.len() == 2 => {
            if let Ok(dict) = obj.cast::<PyDict>() {
                if let (Ok(Some(tag_obj)), Ok(Some(pay_obj))) = (dict.get_item("tag"), dict.get_item("payload")) {
                    if let Ok(tag) = tag_obj.extract::<String>() {
                        return match tag.as_str() {
                            "Ok" => Ok(Value::Variant {
                                type_id: result_tid,
                                tag: 0,
                                tag_name: Rc::from("Ok"),
                                payload: Box::new(py_to_value(&pay_obj, &type_args[0], result_tid)?),
                            }),
                            "Err" => Ok(Value::Variant {
                                type_id: result_tid,
                                tag: 1,
                                tag_name: Rc::from("Err"),
                                payload: Box::new(py_to_value(&pay_obj, &type_args[1], result_tid)?),
                            }),
                            other => Err(format!("Expected Result tag 'Ok' or 'Err', got {:?}", other)),
                        };
                    }
                }
            }
            // Convenience: wrap plain validated return value as Ok(val)
            let ok_val = py_to_value(obj, &type_args[0], result_tid)?;
            Ok(Value::Variant {
                type_id: result_tid,
                tag: 0,
                tag_name: Rc::from("Ok"),
                payload: Box::new(ok_val),
            })
        }
        _ => Err(format!("Unsupported host_fn return type conversion: {}", expected)),
    }
}

fn proofs_to_py<'py>(py: Python<'py>, checker: &TypeChecker) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for p in &checker.contract_proofs {
        let d = PyDict::new(py);
        d.set_item("fn", &p.fn_name)?;
        d.set_item("kind", &p.kind)?;
        d.set_item("status", p.status)?;
        list.append(d)?;
    }
    Ok(list)
}

#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pyfunction]
fn check<'py>(py: Python<'py>, code: &str) -> PyResult<Bound<'py, PyDict>> {
    let res = PyDict::new(py);
    let prog = match load_program(code, "<python>") {
        Ok(p) => p,
        Err(err) => {
            res.set_item("ok", false)?;
            res.set_item("error", error_to_py_dict(py, &err)?)?;
            return Ok(res);
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(err) = checker.check(&prog) {
        res.set_item("ok", false)?;
        res.set_item("error", error_to_py_dict(py, &err)?)?;
        return Ok(res);
    }
    let (caps, ffi) = collect_capability_details(&prog);
    res.set_item("ok", true)?;
    res.set_item("required_capabilities", caps)?;
    res.set_item("required_ffi", ffi)?;
    res.set_item("contract_proofs", proofs_to_py(py, &checker)?)?;
    Ok(res)
}

#[pyfunction]
fn inspect<'py>(py: Python<'py>, code: &str) -> PyResult<Bound<'py, PyDict>> {
    let res = PyDict::new(py);
    let prog = match load_program(code, "<python>") {
        Ok(p) => p,
        Err(err) => {
            res.set_item("ok", false)?;
            res.set_item("error", error_to_py_dict(py, &err)?)?;
            return Ok(res);
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(err) = checker.check(&prog) {
        res.set_item("ok", false)?;
        res.set_item("error", error_to_py_dict(py, &err)?)?;
        return Ok(res);
    }
    let (caps, ffi) = collect_capability_details(&prog);
    let mut std_mods = checker.imported_std_modules.clone();
    std_mods.sort();
    std_mods.dedup();

    let fns = PyList::empty(py);
    let types = PyList::empty(py);
    let enums = PyList::empty(py);
    let externs = PyList::empty(py);
    let tests = PyList::empty(py);

    for item in &prog.items {
        match item {
            TopItem::Fn(f) => {
                let (ptys, ret) = &checker.fn_sigs[&f.name];
                let d = PyDict::new(py);
                d.set_item("name", &f.name)?;
                let ps = PyList::empty(py);
                for (p, t) in f.params.iter().zip(ptys.iter()) {
                    let pd = PyDict::new(py);
                    pd.set_item("name", &p.name)?;
                    pd.set_item("type", t.to_string())?;
                    ps.append(pd)?;
                }
                d.set_item("params", ps)?;
                d.set_item("return_type", ret.to_string())?;
                d.set_item("contracts", f.contracts.iter().map(|c| c.kind.clone()).collect::<Vec<_>>())?;
                fns.append(d)?;
            }
            TopItem::ExternFn(ext) => {
                let (ptys, ret) = &checker.fn_sigs[&ext.name];
                let d = PyDict::new(py);
                d.set_item("name", &ext.name)?;
                d.set_item("binding", ext.binding.as_deref())?;
                let ps = PyList::empty(py);
                for (p, t) in ext.params.iter().zip(ptys.iter()) {
                    let pd = PyDict::new(py);
                    pd.set_item("name", &p.name)?;
                    pd.set_item("type", t.to_string())?;
                    ps.append(pd)?;
                }
                d.set_item("params", ps)?;
                d.set_item("return_type", ret.to_string())?;
                externs.append(d)?;
            }
            TopItem::Type(td) => {
                let d = PyDict::new(py);
                d.set_item("name", &td.name)?;
                let fs = PyDict::new(py);
                for (k, v) in &checker.record_fields[&td.name] {
                    fs.set_item(k, v.to_string())?;
                }
                d.set_item("fields", fs)?;
                types.append(d)?;
            }
            TopItem::Enum(ed) => {
                let d = PyDict::new(py);
                d.set_item("name", &ed.name)?;
                d.set_item("type_params", &ed.type_params)?;
                let vs = PyList::empty(py);
                for v in &ed.variants {
                    let vd = PyDict::new(py);
                    vd.set_item("name", &v.name)?;
                    vd.set_item(
                        "payload",
                        checker.enum_defs[&ed.name].variant_map[&v.name]
                            .payload_type
                            .as_ref()
                            .map(|t| t.to_string()),
                    )?;
                    vs.append(vd)?;
                }
                d.set_item("variants", vs)?;
                enums.append(d)?;
            }
            TopItem::Test(t) => tests.append(&t.name)?,
            _ => {}
        }
    }

    res.set_item("ok", true)?;
    res.set_item("types", types)?;
    res.set_item("enums", enums)?;
    res.set_item("functions", fns)?;
    res.set_item("externs", externs)?;
    res.set_item("tests", tests)?;
    res.set_item("std_modules", std_mods)?;
    res.set_item("enabled_features", stdlib_ext::enabled_features())?;
    res.set_item("required_capabilities", caps)?;
    res.set_item("required_ffi", ffi)?;
    res.set_item("contract_proofs", proofs_to_py(py, &checker)?)?;
    Ok(res)
}

#[pyfunction]
#[pyo3(signature = (
    code,
    *,
    host_fns = None,
    allow_read = None,
    allow_write = None,
    allow_net = None,
    allow_env = None,
    allow_ffi = None,
    allow_db = None,
    allow_wasm = None,
    allow_all = false,
    max_steps = 500_000,
    max_mem_mb = None,
    timeout_ms = None,
    mock_clock_ms = None,
    record_trace = None,
    replay_trace = None
))]
#[allow(clippy::too_many_arguments)]
fn run<'py>(
    py: Python<'py>,
    code: &str,
    host_fns: Option<&Bound<'py, PyDict>>,
    allow_read: Option<Vec<String>>,
    allow_write: Option<Vec<String>>,
    allow_net: Option<Vec<String>>,
    allow_env: Option<Vec<String>>,
    allow_ffi: Option<Vec<String>>,
    allow_db: Option<Vec<String>>,
    allow_wasm: Option<Vec<String>>,
    allow_all: bool,
    max_steps: Option<u64>,
    max_mem_mb: Option<u64>,
    timeout_ms: Option<u64>,
    mock_clock_ms: Option<i64>,
    record_trace: Option<String>,
    replay_trace: Option<String>,
) -> PyResult<Bound<'py, PyDict>> {
    let res = PyDict::new(py);
    let prog = match load_program(code, "<python>") {
        Ok(p) => p,
        Err(err) => {
            res.set_item("ok", false)?;
            res.set_item("error", error_to_py_dict(py, &err)?)?;
            return Ok(res);
        }
    };
    let mut checker = TypeChecker::new();
    if let Err(err) = checker.check(&prog) {
        res.set_item("ok", false)?;
        res.set_item("error", error_to_py_dict(py, &err)?)?;
        return Ok(res);
    }
    let (caps, ffi) = collect_capability_details(&prog);
    let result_tid = compute_result_tid(&checker);
    let module = BytecodeCompiler::new(checker.variant_infos.clone(), checker.record_fields.clone())
        .with_proofs(&checker.contract_proofs)
        .compile(&prog);

    let policy = if allow_all {
        CapabilityPolicy::allow_all()
    } else {
        let rd = allow_read.unwrap_or_default();
        let wr = allow_write.unwrap_or_default();
        let nt = allow_net.unwrap_or_default();
        let ev = allow_env.unwrap_or_default();
        let mut ff = allow_ffi.unwrap_or_default();
        if let Some(hmap) = host_fns {
            for (k, _) in hmap.iter() {
                if let Ok(name) = k.extract::<String>() {
                    let target = format!("host:{}", name);
                    if !ff.contains(&target) {
                        ff.push(target);
                    }
                }
            }
        }
        let db = allow_db.unwrap_or_default();
        let wm = allow_wasm.unwrap_or_default();
        CapabilityPolicy::with_dirs(
            !rd.is_empty(),
            !wr.is_empty(),
            !nt.is_empty(),
            !ev.is_empty(),
            !ff.is_empty(),
            rd,
            wr,
            nt,
            ev,
            ff,
        )
        .with_db_dirs(db)
        .with_wasm_dirs(wm)
    };

    let mut stdout_buf = Vec::<u8>::new();
    let mut vm = FlowVM::new(policy, &mut stdout_buf);
    vm.result_type_id = result_tid;
    vm.record_fields = checker.record_fields.clone();
    vm.mock_clock_ms = mock_clock_ms;
    if let Some(steps) = max_steps {
        vm.set_max_steps(steps);
    }
    if let Some(mb) = max_mem_mb {
        if mb > 0 {
            vm.set_max_mem_mb(mb);
        }
    }
    if let Some(ms) = timeout_ms {
        if ms > 0 {
            vm.set_timeout_ms(ms);
        }
    }
    if record_trace.is_some() {
        vm.recorder = Some(flow::trace::TraceRecorder::new());
    }
    if let Some(ref rep_path) = replay_trace {
        match flow::trace::TraceReplayer::from_file(rep_path) {
            Ok(rep) => vm.replayer = Some(rep),
            Err(msg) => {
                res.set_item("ok", false)?;
                res.set_item("error", error_to_py_dict(py, &FlowError::new("ReplayError", "R010", msg, None))?)?;
                return Ok(res);
            }
        }
    }
    for (name, spec) in &checker.extern_specs {
        vm.extern_specs.insert(
            name.clone(),
            ExternAdapterSpec {
                name: spec.name.clone(),
                binding: spec.binding.clone(),
                param_types: spec.param_types.clone(),
                ret_type: spec.ret_type.clone(),
                argv_override: None,
                persistent: false,
                timeout_ms: None,
            },
        );
    }

    if let Some(hmap) = host_fns {
        for (k, v) in hmap.iter() {
            let fn_name: String = k.extract()?;
            let py_fn: Py<PyAny> = v.unbind();
            let cb: HostCallback = Rc::new(move |spec: &ExternAdapterSpec, args: &[Value], span: &SourceSpan| {
                let fail = |msg: String| -> Result<Value, FlowError> {
                    if spec.returns_result_str() {
                        Ok(Value::Variant {
                            type_id: result_tid,
                            tag: 1,
                            tag_name: Rc::from("Err"),
                            payload: Box::new(Value::Str(msg)),
                        })
                    } else {
                        Err(FlowError::new("RuntimeError", "R006", msg, Some(span.clone())))
                    }
                };
                Python::attach(|py| {
                    let py_args: Vec<Py<PyAny>> = match args.iter().map(|a| value_to_py(py, a)).collect() {
                        Ok(v) => v,
                        Err(e) => return fail(format!("Host arg conversion failed for '{}': {}", spec.name, e)),
                    };
                    let tuple = match PyTuple::new(py, py_args) {
                        Ok(t) => t,
                        Err(e) => return fail(e.to_string()),
                    };
                    let ret = match py_fn.call1(py, tuple) {
                        Ok(r) => r,
                        Err(e) => return fail(format!("Host function '{}' raised: {}", spec.name, e)),
                    };
                    match py_to_value(ret.bind(py), &spec.ret_type, result_tid) {
                        Ok(val) => Ok(val),
                        Err(msg) => fail(format!("Host function '{}' return error: {}", spec.name, msg)),
                    }
                })
            });
            vm.host_fns.insert(fn_name, cb);
        }
    }

    let vm_res = vm.run(&module);
    if let (Some(ref rec_path), Some(ref rec)) = (&record_trace, &vm.recorder) {
        let _ = rec.write_to_file(rec_path);
    }
    let stdout_str = String::from_utf8_lossy(&stdout_buf).into_owned();
    match vm_res {
        Ok(val) => {
            res.set_item("ok", true)?;
            res.set_item("value", value_to_py(py, &val)?)?;
            res.set_item("stdout", stdout_str)?;
            res.set_item("required_capabilities", caps)?;
            res.set_item("required_ffi", ffi)?;
            res.set_item("contract_proofs", proofs_to_py(py, &checker)?)?;
        }
        Err(err) => {
            res.set_item("ok", false)?;
            res.set_item("stdout", stdout_str)?;
            res.set_item("error", error_to_py_dict(py, &err)?)?;
        }
    }
    Ok(res)
}

#[pymodule]
fn flow_lang(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(check, m)?)?;
    m.add_function(wrap_pyfunction!(inspect, m)?)?;
    m.add_function(wrap_pyfunction!(run, m)?)?;
    Ok(())
}

//! Zero-dependency standard library (`std/*`) and builtin signatures for Flow v0.5 (Rust).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::error::{FlowError, SourceSpan};
use crate::types::FlowType;
use crate::vm::{FlowVM, Value};

pub struct BuiltinSig {
    pub params: Vec<FlowType>,
    pub ret: FlowType,
    pub type_params: Vec<&'static str>,
}

pub const CORE_BUILTIN_NAMES: &[&str] = &[
    "print", "str", "len", "len_str", "range", "push", "concat", "map", "filter", "reduce", "assert", "trust",
    // v0.3/v0.4 legacy globals
    "read_file", "write_file", "split", "join", "trim", "starts_with", "contains", "to_int", "to_float",
    "json_valid", "json_get_str", "json_get_int", "json_get_float", "json_get_bool",
];

pub const ALL_BUILTIN_NAMES: &[&str] = &[
    "print", "str", "len", "len_str", "range", "push", "concat", "map", "filter", "reduce", "assert", "trust",
    "read_file", "write_file", "exists", "list_dir", "mkdir_all", "remove_file", "split", "join", "trim", "starts_with", "contains", "to_int", "to_float",
    "replace", "to_upper", "to_lower",
    "assert_eq", "assert_ok", "assert_err", "approx_eq", "assert_snapshot",
    "json_valid", "json_get_str", "json_get_int", "json_get_float", "json_get_bool",
    "json_stringify", "json_get_list_str", "json_get_list_int",
    "abs_int", "abs_float", "min_int", "max_int", "sqrt", "pow", "floor", "ceil", "round",
    "sin", "cos", "log", "clamp_int", "clamp_float",
    "sort_int", "sort_str", "reverse", "take", "drop", "unique_int", "unique_str", "any", "all",
    "chunk", "flatten", "zip", "find",
    "sha256", "sha512", "hmac_sha256", "verify_hmac_sha256", "const_time_eq", "csv_parse", "csv_stringify", "env_get",
    "toml_parse", "toml_get_str", "toml_get_int",
    "yaml_parse", "yaml_stringify",
    "unix_time_ms", "format_iso8601", "parse_iso8601", "add_seconds", "diff_ms", "set_mock_clock_ms", "clear_mock_clock",
    "b64_encode", "b64_decode", "hex_encode", "hex_decode", "url_encode", "url_decode",
    "bytes_from_str", "bytes_to_str", "bytes_len", "bytes_slice", "bytes_concat",
    "path_join", "path_ext", "path_stem", "path_normalize",
    "url_parse", "url_join", "url_query_params", "url_query_params_all", "form_encode", "parse_cookies", "route_match",
    "render_template",
    "log_info", "log_warn", "log_error",
    "uuid_v4", "uuid_v7",
    "http_get", "http_post", "http_request", "http_get_headers", "http_post_json", "http_fetch", "http_fetch_retry", "http_batch",
    "resp_json", "resp_text", "resp_with_cors", "resp_sse",
    "regex_match", "regex_find", "regex_find_all", "regex_replace", "regex_captures",
    "db_exec", "db_query", "db_exec_params", "db_query_params",
    "wasm_call_i64", "wasm_call_str", "wasm_call_f64", "wasm_call_f64_list", "wasm_call_bytes",
    "cosine_similarity", "ai_complete", "ai_json",
    "map_new", "map_set", "map_get", "map_has", "map_remove", "map_keys", "map_len", "map_merge",
];

pub fn std_module_names(module: &str) -> Option<&'static [&'static str]> {
    match module {
        "std/fs" => Some(&["read_file", "write_file", "exists", "list_dir", "mkdir_all", "remove_file"]),
        "std/json" => Some(&["json_valid", "json_get_str", "json_get_int", "json_get_float", "json_get_bool", "json_stringify", "json_get_list_str", "json_get_list_int"]),
        "std/str" => Some(&["split", "join", "trim", "starts_with", "contains", "to_int", "to_float", "replace", "to_upper", "to_lower"]),
        "std/math" => Some(&["abs_int", "abs_float", "min_int", "max_int", "sqrt", "pow", "floor", "ceil", "round", "sin", "cos", "log", "clamp_int", "clamp_float"]),
        "std/list" => Some(&["sort_int", "sort_str", "reverse", "take", "drop", "unique_int", "unique_str", "any", "all", "chunk", "flatten", "zip", "find"]),
        "std/map" => Some(&["map_new", "map_set", "map_get", "map_has", "map_remove", "map_keys", "map_len", "map_merge"]),
        "std/hash" => Some(&["sha256", "sha512", "hmac_sha256", "verify_hmac_sha256", "const_time_eq"]),
        "std/time" => Some(&["unix_time_ms", "format_iso8601", "parse_iso8601", "add_seconds", "diff_ms", "set_mock_clock_ms", "clear_mock_clock"]),
        "std/base64" => Some(&["b64_encode", "b64_decode", "hex_encode", "hex_decode", "url_encode", "url_decode"]),
        "std/bytes" => Some(&["bytes_from_str", "bytes_to_str", "bytes_len", "bytes_slice", "bytes_concat"]),
        "std/path" => Some(&["path_join", "path_ext", "path_stem", "path_normalize"]),
        "std/url" => Some(&["url_parse", "url_join", "url_query_params", "url_query_params_all", "form_encode", "parse_cookies", "route_match"]),
        "std/template" => Some(&["render_template"]),
        "std/log" => Some(&["log_info", "log_warn", "log_error"]),
        "std/uuid" => Some(&["uuid_v4", "uuid_v7"]),
        "std/csv" => Some(&["csv_parse", "csv_stringify"]),
        "std/toml" => Some(&["toml_parse", "toml_get_str", "toml_get_int"]),
        "std/yaml" => Some(&["yaml_parse", "yaml_stringify"]),
        "std/test" => Some(&["assert_eq", "assert_ok", "assert_err", "approx_eq", "assert_snapshot"]),
        "std/env" => Some(&["env_get"]),
        "std/http" => Some(&["http_get", "http_post", "http_request", "http_get_headers", "http_post_json", "http_fetch", "http_fetch_retry", "http_batch", "resp_json", "resp_text", "resp_with_cors", "resp_sse"]),
        "std/regex" => Some(&["regex_match", "regex_find", "regex_find_all", "regex_replace", "regex_captures"]),
        "std/sqlite" => Some(&["db_exec", "db_query", "db_exec_params", "db_query_params"]),
        "std/wasm" => Some(&["wasm_call_i64", "wasm_call_str", "wasm_call_f64", "wasm_call_f64_list", "wasm_call_bytes"]),
        "std/ai" => Some(&["cosine_similarity", "ai_complete", "ai_json"]),
        _ => None,
    }
}

pub const ALL_STD_MODULES: &[&str] = &[
    "std/fs", "std/json", "std/str", "std/math", "std/list", "std/map",
    "std/hash", "std/time", "std/base64", "std/bytes", "std/path", "std/url",
    "std/template", "std/log", "std/uuid", "std/csv", "std/toml", "std/yaml",
    "std/test", "std/env", "std/http", "std/regex", "std/sqlite", "std/wasm", "std/ai",
];

pub fn std_module_for_builtin(name: &str) -> Option<&'static str> {
    for m in ALL_STD_MODULES {
        if let Some(ns) = std_module_names(m) {
            if ns.contains(&name) {
                return Some(m);
            }
        }
    }
    None
}

pub fn is_core_builtin(name: &str) -> bool {
    CORE_BUILTIN_NAMES.contains(&name)
}

pub fn builtin_sig(name: &str) -> Option<BuiltinSig> {
    use FlowType::*;
    let ta = || Var("A".to_string());
    let tb = || Var("B".to_string());
    let res = |ok, err| FlowType::result(ok, err);
    let lst = |el| List(Box::new(el));
    let s = |params, ret, tps: Vec<&'static str>| BuiltinSig { params, ret, type_params: tps };
    Some(match name {
        "print" => s(vec![ta()], Unit, vec!["A"]),
        "str" => s(vec![ta()], Str, vec!["A"]),
        "len" => s(vec![lst(ta())], Int, vec!["A"]),
        "len_str" => s(vec![Str], Int, vec![]),
        "range" => s(vec![Int, Int], lst(Int), vec![]),
        "push" => s(vec![lst(ta()), ta()], lst(ta()), vec!["A"]),
        "concat" => s(vec![lst(ta()), lst(ta())], lst(ta()), vec!["A"]),
        "map" => s(vec![lst(ta()), Fn { params: vec![ta()], ret: Box::new(tb()) }], lst(tb()), vec!["A", "B"]),
        "filter" => s(vec![lst(ta()), Fn { params: vec![ta()], ret: Box::new(Bool) }], lst(ta()), vec!["A"]),
        "reduce" => s(vec![lst(ta()), tb(), Fn { params: vec![tb(), ta()], ret: Box::new(tb()) }], tb(), vec!["A", "B"]),
        "assert" => s(vec![Bool, Str], Unit, vec![]),
        "trust" => s(vec![ta(), Str], ta(), vec!["A"]),
        // std/fs
        "read_file" => s(vec![Str], res(Str, Str), vec![]),
        "write_file" => s(vec![Str, Str], res(Unit, Str), vec![]),
        "exists" => s(vec![Str], res(Bool, Str), vec![]),
        "list_dir" => s(vec![Str], res(lst(Str), Str), vec![]),
        "mkdir_all" => s(vec![Str], res(Unit, Str), vec![]),
        "remove_file" => s(vec![Str], res(Unit, Str), vec![]),
        // std/str
        "split" => s(vec![Str, Str], lst(Str), vec![]),
        "join" => s(vec![lst(Str), Str], Str, vec![]),
        "trim" => s(vec![Str], Str, vec![]),
        "starts_with" => s(vec![Str, Str], Bool, vec![]),
        "contains" => s(vec![Str, Str], Bool, vec![]),
        "replace" => s(vec![Str, Str, Str], Str, vec![]),
        "to_upper" => s(vec![Str], Str, vec![]),
        "to_lower" => s(vec![Str], Str, vec![]),
        "to_int" => s(vec![Str], res(Int, Str), vec![]),
        "to_float" => s(vec![Str], res(Float, Str), vec![]),
        // std/test
        "assert_eq" => s(vec![ta(), ta(), Str], Unit, vec!["A"]),
        "assert_ok" => s(vec![res(ta(), tb()), Str], Unit, vec!["A", "B"]),
        "assert_err" => s(vec![res(ta(), tb()), Str], Unit, vec!["A", "B"]),
        "approx_eq" => s(vec![Float, Float, Float], Bool, vec![]),
        "assert_snapshot" => s(vec![Str, Str], Unit, vec![]),
        // std/json
        "json_valid" => s(vec![Str], Bool, vec![]),
        "json_get_str" => s(vec![Str, Str], res(Str, Str), vec![]),
        "json_get_int" => s(vec![Str, Str], res(Int, Str), vec![]),
        "json_get_float" => s(vec![Str, Str], res(Float, Str), vec![]),
        "json_get_bool" => s(vec![Str, Str], res(Bool, Str), vec![]),
        "json_stringify" => s(vec![ta()], Str, vec!["A"]),
        "json_get_list_str" => s(vec![Str, Str], res(lst(Str), Str), vec![]),
        "json_get_list_int" => s(vec![Str, Str], res(lst(Int), Str), vec![]),
        // std/math
        "abs_int" => s(vec![Int], Int, vec![]),
        "abs_float" => s(vec![Float], Float, vec![]),
        "min_int" => s(vec![Int, Int], Int, vec![]),
        "max_int" => s(vec![Int, Int], Int, vec![]),
        "sqrt" => s(vec![Float], res(Float, Str), vec![]),
        "pow" => s(vec![Float, Float], Float, vec![]),
        "floor" => s(vec![Float], Int, vec![]),
        "ceil" => s(vec![Float], Int, vec![]),
        "round" => s(vec![Float], Int, vec![]),
        "sin" => s(vec![Float], Float, vec![]),
        "cos" => s(vec![Float], Float, vec![]),
        "log" => s(vec![Float], res(Float, Str), vec![]),
        "clamp_int" => s(vec![Int, Int, Int], Int, vec![]),
        "clamp_float" => s(vec![Float, Float, Float], Float, vec![]),
        // std/list
        "sort_int" => s(vec![lst(Int)], lst(Int), vec![]),
        "sort_str" => s(vec![lst(Str)], lst(Str), vec![]),
        "reverse" => s(vec![lst(ta())], lst(ta()), vec!["A"]),
        "take" => s(vec![lst(ta()), Int], lst(ta()), vec!["A"]),
        "drop" => s(vec![lst(ta()), Int], lst(ta()), vec!["A"]),
        "unique_int" => s(vec![lst(Int)], lst(Int), vec![]),
        "unique_str" => s(vec![lst(Str)], lst(Str), vec![]),
        "any" => s(vec![lst(ta()), Fn { params: vec![ta()], ret: Box::new(Bool) }], Bool, vec!["A"]),
        "all" => s(vec![lst(ta()), Fn { params: vec![ta()], ret: Box::new(Bool) }], Bool, vec!["A"]),
        "chunk" => s(vec![lst(ta()), Int], res(lst(lst(ta())), Str), vec!["A"]),
        "flatten" => s(vec![lst(lst(ta()))], lst(ta()), vec!["A"]),
        "zip" => s(vec![lst(ta()), lst(ta())], lst(lst(ta())), vec!["A"]),
        "find" => s(vec![lst(ta()), Fn { params: vec![ta()], ret: Box::new(Bool) }], res(ta(), Str), vec!["A"]),
        // std/map (immutable Map<String, V>)
        "map_new" => s(vec![], Map(Box::new(ta())), vec!["A"]),
        "map_set" => s(vec![Map(Box::new(ta())), Str, ta()], Map(Box::new(ta())), vec!["A"]),
        "map_get" => s(vec![Map(Box::new(ta())), Str], res(ta(), Str), vec!["A"]),
        "map_has" => s(vec![Map(Box::new(ta())), Str], Bool, vec!["A"]),
        "map_remove" => s(vec![Map(Box::new(ta())), Str], Map(Box::new(ta())), vec!["A"]),
        "map_keys" => s(vec![Map(Box::new(ta()))], lst(Str), vec!["A"]),
        "map_len" => s(vec![Map(Box::new(ta()))], Int, vec!["A"]),
        "map_merge" => s(vec![Map(Box::new(ta())), Map(Box::new(ta()))], Map(Box::new(ta())), vec!["A"]),
        // std/hash, std/time, std/csv, std/env, std/http
        "sha256" => s(vec![Str], Str, vec![]),
        "sha512" => s(vec![Str], Str, vec![]),
        "hmac_sha256" => s(vec![Str, Str], Str, vec![]),
        "verify_hmac_sha256" => s(vec![Str, Str, Str], Bool, vec![]),
        "const_time_eq" => s(vec![Str, Str], Bool, vec![]),
        "csv_stringify" => s(vec![lst(lst(Str))], Str, vec![]),
        "toml_parse" => s(vec![Str], res(Map(Box::new(Str)), Str), vec![]),
        "toml_get_str" => s(vec![Str, Str], res(Str, Str), vec![]),
        "toml_get_int" => s(vec![Str, Str], res(Int, Str), vec![]),
        "yaml_parse" => s(vec![Str], res(Map(Box::new(Str)), Str), vec![]),
        "yaml_stringify" => s(vec![Map(Box::new(Str))], Str, vec![]),
        "unix_time_ms" => s(vec![], Int, vec![]),
        "format_iso8601" => s(vec![Int], Str, vec![]),
        "parse_iso8601" => s(vec![Str], res(Int, Str), vec![]),
        "add_seconds" => s(vec![Int, Int], Int, vec![]),
        "diff_ms" => s(vec![Int, Int], Int, vec![]),
        "set_mock_clock_ms" => s(vec![Int], Unit, vec![]),
        "clear_mock_clock" => s(vec![], Unit, vec![]),
        // std/base64
        "b64_encode" => s(vec![Str], Str, vec![]),
        "b64_decode" => s(vec![Str], res(Str, Str), vec![]),
        "hex_encode" => s(vec![Str], Str, vec![]),
        "hex_decode" => s(vec![Str], res(Str, Str), vec![]),
        "url_encode" => s(vec![Str], Str, vec![]),
        "url_decode" => s(vec![Str], res(Str, Str), vec![]),
        // std/bytes (List<Int>)
        "bytes_from_str" => s(vec![Str], lst(Int), vec![]),
        "bytes_to_str" => s(vec![lst(Int)], res(Str, Str), vec![]),
        "bytes_len" => s(vec![lst(Int)], Int, vec![]),
        "bytes_slice" => s(vec![lst(Int), Int, Int], lst(Int), vec![]),
        "bytes_concat" => s(vec![lst(Int), lst(Int)], lst(Int), vec![]),
        // std/path
        "path_join" => s(vec![Str, Str], Str, vec![]),
        "path_ext" => s(vec![Str], Str, vec![]),
        "path_stem" => s(vec![Str], Str, vec![]),
        "path_normalize" => s(vec![Str], Str, vec![]),
        // std/url
        "url_parse" => s(vec![Str], res(Map(Box::new(Str)), Str), vec![]),
        "url_join" => s(vec![Str, Str], res(Str, Str), vec![]),
        "url_query_params" => s(vec![Str], res(Map(Box::new(Str)), Str), vec![]),
        "url_query_params_all" => s(vec![Str], res(Map(Box::new(lst(Str))), Str), vec![]),
        "form_encode" => s(vec![Map(Box::new(Str))], Str, vec![]),
        "parse_cookies" => s(vec![Str], Map(Box::new(Str)), vec![]),
        "route_match" => s(vec![Str, Str], res(Map(Box::new(Str)), Str), vec![]),
        // std/template
        "render_template" => s(vec![Str, Map(Box::new(Str))], Str, vec![]),
        // std/log
        "log_info" => s(vec![Str, Map(Box::new(Str))], Unit, vec![]),
        "log_warn" => s(vec![Str, Map(Box::new(Str))], Unit, vec![]),
        "log_error" => s(vec![Str, Map(Box::new(Str))], Unit, vec![]),
        // std/uuid
        "uuid_v4" => s(vec![], res(Str, Str), vec![]),
        "uuid_v7" => s(vec![], res(Str, Str), vec![]),
        "csv_parse" => s(vec![Str], res(lst(lst(Str)), Str), vec![]),
        "env_get" => s(vec![Str], res(Str, Str), vec![]),
        "http_get" => s(vec![Str], res(Str, Str), vec![]),
        "http_post" => s(vec![Str, Str, Str], res(Str, Str), vec![]),
        "http_request" => s(vec![Str, Str, Str, Str], res(Str, Str), vec![]),
        "http_get_headers" => s(vec![Str, Map(Box::new(Str))], res(Str, Str), vec![]),
        "http_post_json" => s(vec![Str, Str, Map(Box::new(Str))], res(Str, Str), vec![]),
        "http_fetch" => s(vec![Str, Str, Map(Box::new(Str)), Str], res(Map(Box::new(Str)), Str), vec![]),
        "http_fetch_retry" => s(vec![Str, Str, Map(Box::new(Str)), Str, Int], res(Map(Box::new(Str)), Str), vec![]),
        "http_batch" => s(vec![lst(Str), Int], res(lst(Map(Box::new(Str))), Str), vec![]),
        "resp_json" => s(vec![Int, Str], Record("HttpResp".to_string()), vec![]),
        "resp_text" => s(vec![Int, Str], Record("HttpResp".to_string()), vec![]),
        "resp_with_cors" => s(vec![Record("HttpResp".to_string()), Str], Record("HttpResp".to_string()), vec![]),
        "resp_sse" => s(vec![lst(Str)], Record("HttpResp".to_string()), vec![]),
        // std/regex (--features regex)
        "regex_match" => s(vec![Str, Str], res(Bool, Str), vec![]),
        "regex_find" => s(vec![Str, Str], res(Str, Str), vec![]),
        "regex_find_all" => s(vec![Str, Str], res(lst(Str), Str), vec![]),
        "regex_replace" => s(vec![Str, Str, Str], res(Str, Str), vec![]),
        "regex_captures" => s(vec![Str, Str], res(lst(Str), Str), vec![]),
        // std/sqlite (--features sqlite)
        "db_exec" => s(vec![Str, Str], res(Int, Str), vec![]),
        "db_query" => s(vec![Str, Str], res(lst(lst(Str)), Str), vec![]),
        "db_exec_params" => s(vec![Str, Str, lst(Str)], res(Int, Str), vec![]),
        "db_query_params" => s(vec![Str, Str, lst(Str)], res(lst(lst(Str)), Str), vec![]),
        // std/wasm (--features wasm)
        "wasm_call_i64" => s(vec![Str, Str, lst(Int)], res(Int, Str), vec![]),
        "wasm_call_str" => s(vec![Str, Str, Str], res(Str, Str), vec![]),
        "wasm_call_f64" => s(vec![Str, Str, lst(Float)], res(Float, Str), vec![]),
        "wasm_call_f64_list" => s(vec![Str, Str, lst(Float)], res(lst(Float), Str), vec![]),
        "wasm_call_bytes" => s(vec![Str, Str, lst(Int)], res(lst(Int), Str), vec![]),
        // std/ai (cosine_similarity pure; LLM calls via --features ai)
        "cosine_similarity" => s(vec![lst(Float), lst(Float)], res(Float, Str), vec![]),
        "ai_complete" => s(vec![Str, Str, Str, Str], res(Str, Str), vec![]),
        "ai_json" => s(vec![Str, Str, Str, Str], res(Str, Str), vec![]),
        _ => return None,
    })
}

pub fn call_builtin(vm: &mut FlowVM, name: &str, args: Vec<Value>, span: &SourceSpan) -> Result<Value, FlowError> {
    match name {
        "print" => {
            let _ = writeln!(vm.stdout, "{}", args[0].format_flow());
            Ok(Value::Unit)
        }
        "str" => Ok(Value::Str(args[0].format_flow())),
        "len" => match &args[0] {
            Value::List(xs) => Ok(Value::Int(xs.len() as i64)),
            _ => unreachable!(),
        },
        "len_str" => match &args[0] {
            Value::Str(s) => Ok(Value::Int(s.chars().count() as i64)),
            _ => unreachable!(),
        },
        "range" => match (&args[0], &args[1]) {
            (Value::Int(a), Value::Int(b)) => {
                if *b <= *a {
                    return Ok(Value::List(Vec::new()));
                }
                let count = (*b as i128 - *a as i128) as u128;
                const MAX_RANGE_LEN: u128 = 1_000_000;
                if count > MAX_RANGE_LEN {
                    return Err(FlowError::new(
                        "RuntimeError",
                        "R002",
                        format!("range() length {} exceeds safety limit ({})", count, MAX_RANGE_LEN),
                        Some(span.clone()),
                    ));
                }
                let count_u64 = count as u64;
                vm.charge_alloc(count_u64.saturating_mul(48), span)?;
                if vm.remaining_steps != u64::MAX {
                    if count_u64 > vm.remaining_steps {
                        return Err(FlowError::new(
                            "RuntimeError",
                            "R007",
                            "Execution step limit (fuel) exceeded inside range()".to_string(),
                            Some(span.clone()),
                        ));
                    }
                    vm.remaining_steps -= count_u64;
                }
                Ok(Value::List((*a..*b).map(Value::Int).collect()))
            }
            _ => unreachable!(),
        },
        "push" => match &args[0] {
            Value::List(xs) => {
                vm.charge_alloc((xs.len() as u64 + 1).saturating_mul(48), span)?;
                let mut out = xs.clone();
                out.push(args[1].clone());
                Ok(Value::List(out))
            }
            _ => unreachable!(),
        },
        "concat" => match (&args[0], &args[1]) {
            (Value::List(a), Value::List(b)) => {
                vm.charge_alloc((a.len() as u64 + b.len() as u64).saturating_mul(48), span)?;
                let mut out = a.clone();
                out.extend(b.iter().cloned());
                Ok(Value::List(out))
            }
            _ => unreachable!(),
        },
        "map" => {
            let Value::List(xs) = args[0].clone() else { unreachable!() };
            let f = &args[1];
            let mut out = Vec::with_capacity(xs.len());
            for item in xs {
                out.push(vm.call_value_1(f, item, span)?);
            }
            Ok(Value::List(out))
        }
        "filter" => {
            let Value::List(xs) = args[0].clone() else { unreachable!() };
            let f = &args[1];
            let mut out = Vec::new();
            for item in xs {
                if let Value::Bool(true) = vm.call_value_1(f, item.clone(), span)? {
                    out.push(item);
                }
            }
            Ok(Value::List(out))
        }
        "reduce" => {
            let Value::List(xs) = args[0].clone() else { unreachable!() };
            let mut acc = args[1].clone();
            let f = &args[2];
            for item in xs {
                acc = vm.call_value_2(f, acc, item, span)?;
            }
            Ok(acc)
        }
        "any" => {
            let Value::List(xs) = args[0].clone() else { unreachable!() };
            let f = &args[1];
            for item in xs {
                if let Value::Bool(true) = vm.call_value_1(f, item, span)? {
                    return Ok(Value::Bool(true));
                }
            }
            Ok(Value::Bool(false))
        }
        "all" => {
            let Value::List(xs) = args[0].clone() else { unreachable!() };
            let f = &args[1];
            for item in xs {
                if let Value::Bool(false) = vm.call_value_1(f, item, span)? {
                    return Ok(Value::Bool(false));
                }
            }
            Ok(Value::Bool(true))
        }
        "assert" => {
            let Value::Bool(ok) = &args[0] else { unreachable!() };
            let Value::Str(msg) = &args[1] else { unreachable!() };
            if !*ok {
                return Err(FlowError::new("AssertionError", "R003", format!("Assertion failed: {}", msg), Some(span.clone())));
            }
            Ok(Value::Unit)
        }
        "read_file" => {
            let Value::Str(p) = &args[0] else { unreachable!() };
            std_read_file_impl(vm, p, span)
        }
        "write_file" => {
            let (Value::Str(p), Value::Str(content)) = (&args[0], &args[1]) else { unreachable!() };
            std_write_file_impl(vm, p, content)
        }
        "exists" => {
            let Value::Str(p) = &args[0] else { unreachable!() };
            std_exists_impl(vm, p, span)
        }
        "list_dir" => {
            let Value::Str(p) = &args[0] else { unreachable!() };
            std_list_dir_impl(vm, p, span)
        }
        "mkdir_all" => {
            let Value::Str(p) = &args[0] else { unreachable!() };
            std_mkdir_all_impl(vm, p)
        }
        "remove_file" => {
            let Value::Str(p) = &args[0] else { unreachable!() };
            std_remove_file_impl(vm, p)
        }
        "trust" => Ok(args[0].clone()),
        "split" => {
            let (Value::Str(s), Value::Str(sep)) = (&args[0], &args[1]) else { unreachable!() };
            vm.charge_fuel(s.len() as u64, span)?;
            let parts: Vec<Value> = if sep.is_empty() {
                s.chars().map(|c| Value::Str(c.to_string())).collect()
            } else {
                s.split(sep.as_str()).map(|p| Value::Str(p.to_string())).collect()
            };
            Ok(Value::List(parts))
        }
        "join" => {
            let (Value::List(xs), Value::Str(sep)) = (&args[0], &args[1]) else { unreachable!() };
            let parts: Vec<String> = xs.iter().map(|v| match v { Value::Str(s) => s.clone(), _ => v.format_flow() }).collect();
            Ok(Value::Str(parts.join(sep.as_str())))
        }
        "trim" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Str(s.trim().to_string()))
        }
        "starts_with" => {
            let (Value::Str(s), Value::Str(pre)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Bool(s.starts_with(pre.as_str())))
        }
        "contains" => {
            let (Value::Str(s), Value::Str(sub)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Bool(s.contains(sub.as_str())))
        }
        "replace" => {
            let (Value::Str(s), Value::Str(a), Value::Str(b)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(Value::Str(s.replace(a.as_str(), b.as_str())))
        }
        "to_upper" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Str(s.to_uppercase()))
        }
        "to_lower" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Str(s.to_lowercase()))
        }
        "to_int" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match s.trim().parse::<i64>() {
                Ok(n) => Ok(vm.make_ok(Value::Int(n))),
                Err(_) => Ok(vm.make_err(format!("Invalid Int: {:?}", s))),
            }
        }
        "to_float" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match s.trim().parse::<f64>() {
                Ok(n) => Ok(vm.make_ok(Value::Float(n))),
                Err(_) => Ok(vm.make_err(format!("Invalid Float: {:?}", s))),
            }
        }
        "abs_int" => match &args[0] {
            Value::Int(i) => i.checked_abs().map(Value::Int).ok_or_else(|| {
                FlowError::new(
                    "RuntimeError",
                    "R001",
                    "Integer overflow in abs_int(-9223372036854775808)",
                    Some(span.clone()),
                )
            }),
            _ => unreachable!(),
        },
        "abs_float" => match &args[0] { Value::Float(f) => Ok(Value::Float(f.abs())), _ => unreachable!() },
        "min_int" => match (&args[0], &args[1]) { (Value::Int(a), Value::Int(b)) => Ok(Value::Int((*a).min(*b))), _ => unreachable!() },
        "max_int" => match (&args[0], &args[1]) { (Value::Int(a), Value::Int(b)) => Ok(Value::Int((*a).max(*b))), _ => unreachable!() },
        "sqrt" => match &args[0] {
            Value::Float(f) if *f < 0.0 => Ok(vm.make_err("sqrt requires non-negative Float")),
            Value::Float(f) => Ok(vm.make_ok(Value::Float(f.sqrt()))),
            _ => unreachable!(),
        },
        "pow" => match (&args[0], &args[1]) { (Value::Float(a), Value::Float(b)) => Ok(Value::Float(a.powf(*b))), _ => unreachable!() },
        "floor" => match &args[0] { Value::Float(f) => Ok(Value::Int(f.floor() as i64)), _ => unreachable!() },
        "ceil" => match &args[0] { Value::Float(f) => Ok(Value::Int(f.ceil() as i64)), _ => unreachable!() },
        "round" => match &args[0] { Value::Float(f) => Ok(Value::Int(f.round() as i64)), _ => unreachable!() },
        "sin" => match &args[0] { Value::Float(f) => Ok(Value::Float(f.sin())), _ => unreachable!() },
        "cos" => match &args[0] { Value::Float(f) => Ok(Value::Float(f.cos())), _ => unreachable!() },
        "log" => match &args[0] {
            Value::Float(f) if *f <= 0.0 => Ok(vm.make_err("log requires positive Float (> 0.0)")),
            Value::Float(f) => Ok(vm.make_ok(Value::Float(f.ln()))),
            _ => unreachable!(),
        },
        "clamp_int" => match (&args[0], &args[1], &args[2]) {
            (Value::Int(v), Value::Int(lo), Value::Int(hi)) => {
                let res = if v < lo { *lo } else if v > hi { *hi } else { *v };
                Ok(Value::Int(res))
            }
            _ => unreachable!(),
        },
        "clamp_float" => match (&args[0], &args[1], &args[2]) {
            (Value::Float(v), Value::Float(lo), Value::Float(hi)) => {
                let res = if v < lo { *lo } else if v > hi { *hi } else { *v };
                Ok(Value::Float(res))
            }
            _ => unreachable!(),
        },
        "assert_eq" => {
            if args[0] != args[1] {
                let Value::Str(msg) = &args[2] else { unreachable!() };
                return Err(FlowError::new(
                    "AssertionError",
                    "R003",
                    format!("assert_eq failed: {} (left = {}, right = {})", msg, args[0].format_flow(), args[1].format_flow()),
                    Some(span.clone()),
                ));
            }
            Ok(Value::Unit)
        }
        "assert_ok" => {
            if !matches!(&args[0], Value::Variant { tag: 0, .. }) {
                let Value::Str(msg) = &args[1] else { unreachable!() };
                return Err(FlowError::new(
                    "AssertionError",
                    "R003",
                    format!("assert_ok failed: {} (got {})", msg, args[0].format_flow()),
                    Some(span.clone()),
                ));
            }
            Ok(Value::Unit)
        }
        "assert_err" => {
            if !matches!(&args[0], Value::Variant { tag: 1, .. }) {
                let Value::Str(msg) = &args[1] else { unreachable!() };
                return Err(FlowError::new(
                    "AssertionError",
                    "R003",
                    format!("assert_err failed: {} (got {})", msg, args[0].format_flow()),
                    Some(span.clone()),
                ));
            }
            Ok(Value::Unit)
        }
        "approx_eq" => match (&args[0], &args[1], &args[2]) {
            (Value::Float(a), Value::Float(b), Value::Float(eps)) => Ok(Value::Bool((a - b).abs() <= eps.abs())),
            _ => unreachable!(),
        },
        "assert_snapshot" => {
            let (Value::Str(snap_name), Value::Str(raw_val)) = (&args[0], &args[1]) else { unreachable!() };
            let Some(ref dir) = vm.snapshot_dir else {
                return Err(FlowError::new(
                    "AssertionError",
                    "R003",
                    "assert_snapshot requires 'flow test' (no snapshot directory configured)",
                    Some(span.clone()),
                ));
            };
            let safe: String = snap_name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                .collect();
            let snap_path = Path::new(dir).join(format!("{}.snap", safe));
            let actual = raw_val.replace("\r\n", "\n");
            if vm.update_snapshots || !snap_path.exists() {
                if let Some(parent) = snap_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                fs::write(&snap_path, &actual).map_err(|e| {
                    FlowError::new("RuntimeError", "R006", format!("Failed writing snapshot {}: {}", snap_path.display(), e), Some(span.clone()))
                })?;
                return Ok(Value::Unit);
            }
            let expected = fs::read_to_string(&snap_path)
                .map_err(|e| FlowError::new("RuntimeError", "R006", format!("Failed reading snapshot {}: {}", snap_path.display(), e), Some(span.clone())))?
                .replace("\r\n", "\n");
            if actual != expected {
                return Err(FlowError::new(
                    "AssertionError",
                    "R003",
                    format!(
                        "Snapshot '{}' mismatch\nexpected: {:?}\nactual:   {:?}\n(re-run with 'flow test --update-snapshots' to accept)",
                        snap_name, expected, actual
                    ),
                    Some(span.clone()),
                ));
            }
            Ok(Value::Unit)
        }
        "sort_int" => {
            let Value::List(xs) = &args[0] else { unreachable!() };
            let n = xs.len() as u64;
            let cost = n.saturating_mul((64 - n.max(1).leading_zeros()) as u64);
            vm.charge_fuel(cost, span)?;
            let mut ints: Vec<i64> = xs.iter().map(|v| match v { Value::Int(i) => *i, _ => unreachable!() }).collect();
            ints.sort();
            Ok(Value::List(ints.into_iter().map(Value::Int).collect()))
        }
        "sort_str" => {
            let Value::List(xs) = &args[0] else { unreachable!() };
            let n = xs.len() as u64;
            let cost = n.saturating_mul((64 - n.max(1).leading_zeros()) as u64);
            vm.charge_fuel(cost, span)?;
            let mut strs: Vec<String> = xs.iter().map(|v| match v { Value::Str(s) => s.clone(), _ => unreachable!() }).collect();
            strs.sort();
            Ok(Value::List(strs.into_iter().map(Value::Str).collect()))
        }
        "reverse" => {
            let Value::List(xs) = &args[0] else { unreachable!() };
            vm.charge_fuel(xs.len() as u64, span)?;
            Ok(Value::List(xs.iter().rev().cloned().collect()))
        }
        "take" => match (&args[0], &args[1]) {
            (Value::List(xs), Value::Int(n)) => Ok(Value::List(xs.iter().take((*n).max(0) as usize).cloned().collect())),
            _ => unreachable!(),
        },
        "drop" => match (&args[0], &args[1]) {
            (Value::List(xs), Value::Int(n)) => Ok(Value::List(xs.iter().skip((*n).max(0) as usize).cloned().collect())),
            _ => unreachable!(),
        },
        "unique_int" => {
            let Value::List(xs) = &args[0] else { unreachable!() };
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for v in xs {
                if let Value::Int(i) = v {
                    if seen.insert(*i) {
                        out.push(Value::Int(*i));
                    }
                }
            }
            Ok(Value::List(out))
        }
        "unique_str" => {
            let Value::List(xs) = &args[0] else { unreachable!() };
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for v in xs {
                if let Value::Str(s) = v {
                    if seen.insert(s.clone()) {
                        out.push(Value::Str(s.clone()));
                    }
                }
            }
            Ok(Value::List(out))
        }
        "map_new" => Ok(Value::Map(std::collections::BTreeMap::new())),
        "map_set" => {
            let (Value::Map(m), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            let mut out = m.clone();
            out.insert(k.clone(), args[2].clone());
            Ok(Value::Map(out))
        }
        "map_get" => {
            let (Value::Map(m), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match m.get(k) {
                Some(v) => Ok(vm.make_ok(v.clone())),
                None => Ok(vm.make_err(format!("Key not found in map: {:?}", k))),
            }
        }
        "map_has" => {
            let (Value::Map(m), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Bool(m.contains_key(k)))
        }
        "map_remove" => {
            let (Value::Map(m), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            let mut out = m.clone();
            out.remove(k);
            Ok(Value::Map(out))
        }
        "map_keys" => {
            let Value::Map(m) = &args[0] else { unreachable!() };
            Ok(Value::List(m.keys().map(|k| Value::Str(k.clone())).collect()))
        }
        "map_len" => {
            let Value::Map(m) = &args[0] else { unreachable!() };
            Ok(Value::Int(m.len() as i64))
        }
        "map_merge" => {
            let (Value::Map(a), Value::Map(b)) = (&args[0], &args[1]) else { unreachable!() };
            let mut out = a.clone();
            for (k, v) in b {
                out.insert(k.clone(), v.clone());
            }
            Ok(Value::Map(out))
        }
        "sha256" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Str(sha256_hex(s.as_bytes())))
        }
        "chunk" => {
            let (Value::List(xs), Value::Int(size)) = (&args[0], &args[1]) else { unreachable!() };
            if *size <= 0 {
                return Ok(vm.make_err("chunk size must be positive"));
            }
            let out: Vec<Value> = xs.chunks(*size as usize).map(|c| Value::List(c.to_vec())).collect();
            Ok(vm.make_ok(Value::List(out)))
        }
        "flatten" => {
            let Value::List(xs) = &args[0] else { unreachable!() };
            let mut out = Vec::new();
            for item in xs {
                if let Value::List(inner) = item {
                    out.extend(inner.iter().cloned());
                }
            }
            Ok(Value::List(out))
        }
        "zip" => {
            let (Value::List(a), Value::List(b)) = (&args[0], &args[1]) else { unreachable!() };
            let out: Vec<Value> = a
                .iter()
                .zip(b.iter())
                .map(|(x, y)| Value::List(vec![x.clone(), y.clone()]))
                .collect();
            Ok(Value::List(out))
        }
        "find" => {
            let Value::List(xs) = args[0].clone() else { unreachable!() };
            let f = &args[1];
            for item in xs {
                if let Value::Bool(true) = vm.call_value_1(f, item.clone(), span)? {
                    return Ok(vm.make_ok(item));
                }
            }
            Ok(vm.make_err("No matching element found"))
        }
        "unix_time_ms" => {
            if let Some(ref mut rep) = vm.replayer {
                let ev = rep.next_event("clock", "unix_time_ms", b"", span)?;
                return crate::trace::TraceReplayer::decode_value(
                    &ev,
                    &FlowType::Int,
                    &vm.record_fields,
                    vm.result_type_id,
                    span,
                );
            }
            let now = vm.now_ms();
            if let Some(ref mut rec) = vm.recorder {
                rec.record_value("clock", "unix_time_ms", b"", true, &Value::Int(now));
            }
            Ok(Value::Int(now))
        }
        "format_iso8601" => {
            let Value::Int(ms) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::format_iso8601(*ms)))
        }
        "parse_iso8601" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match crate::stdlib_pure::parse_iso8601(s) {
                Ok(ms) => Ok(vm.make_ok(Value::Int(ms))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "add_seconds" => {
            let (Value::Int(ms), Value::Int(secs)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Int(ms.saturating_add(secs.saturating_mul(1000))))
        }
        "diff_ms" => {
            let (Value::Int(a), Value::Int(b)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Int(a.saturating_sub(*b)))
        }
        "set_mock_clock_ms" => {
            let Value::Int(ms) = &args[0] else { unreachable!() };
            vm.mock_clock_ms = Some(*ms);
            Ok(Value::Unit)
        }
        "clear_mock_clock" => {
            vm.mock_clock_ms = None;
            Ok(Value::Unit)
        }
        "b64_encode" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::b64_encode(s.as_bytes())))
        }
        "b64_decode" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match crate::stdlib_pure::b64_decode(s) {
                Ok(d) => Ok(vm.make_ok(Value::Str(d))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "hex_encode" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::hex_encode(s.as_bytes())))
        }
        "hex_decode" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match crate::stdlib_pure::hex_decode(s) {
                Ok(d) => Ok(vm.make_ok(Value::Str(d))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "url_encode" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::url_encode(s)))
        }
        "url_decode" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match crate::stdlib_pure::url_decode(s) {
                Ok(d) => Ok(vm.make_ok(Value::Str(d))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "bytes_from_str" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            vm.charge_alloc((s.len() as u64).saturating_mul(48), span)?;
            Ok(crate::stdlib_pure::bytes_from_str(s))
        }
        "bytes_to_str" => {
            let Value::List(bs) = &args[0] else { unreachable!() };
            vm.charge_alloc(bs.len() as u64, span)?;
            Ok(crate::stdlib_pure::bytes_to_str(vm, bs))
        }
        "bytes_len" => {
            let Value::List(bs) = &args[0] else { unreachable!() };
            Ok(Value::Int(bs.len() as i64))
        }
        "bytes_slice" => {
            let (Value::List(bs), Value::Int(start), Value::Int(end)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            let out = crate::stdlib_pure::bytes_slice(bs, *start, *end);
            if let Value::List(ref xs) = out {
                vm.charge_alloc((xs.len() as u64).saturating_mul(48), span)?;
            }
            Ok(out)
        }
        "bytes_concat" => {
            let (Value::List(a), Value::List(b)) = (&args[0], &args[1]) else { unreachable!() };
            vm.charge_alloc((a.len() as u64 + b.len() as u64).saturating_mul(48), span)?;
            let mut out = a.clone();
            out.extend(b.iter().cloned());
            Ok(Value::List(out))
        }
        "path_join" => {
            let (Value::Str(a), Value::Str(b)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::path_join(a, b)))
        }
        "path_ext" => {
            let Value::Str(p) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::path_ext(p)))
        }
        "path_stem" => {
            let Value::Str(p) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::path_stem(p)))
        }
        "path_normalize" => {
            let Value::Str(p) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::path_normalize(p)))
        }
        "url_parse" => {
            let Value::Str(u) = &args[0] else { unreachable!() };
            Ok(crate::stdlib_pure::url_parse(vm, u))
        }
        "url_join" => {
            let (Value::Str(b), Value::Str(rel)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_pure::url_join(vm, b, rel))
        }
        "url_query_params" => {
            let Value::Str(u) = &args[0] else { unreachable!() };
            Ok(crate::stdlib_pure::url_query_params(vm, u))
        }
        "url_query_params_all" => {
            let Value::Str(u) = &args[0] else { unreachable!() };
            Ok(crate::stdlib_pure::url_query_params_all(vm, u))
        }
        "form_encode" => {
            let Value::Map(m) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::form_encode(m)))
        }
        "parse_cookies" => {
            let Value::Str(h) = &args[0] else { unreachable!() };
            Ok(crate::stdlib_pure::parse_cookies(h))
        }
        "route_match" => {
            let (Value::Str(pat), Value::Str(path)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_pure::route_match(vm, pat, path))
        }
        "render_template" => {
            let (Value::Str(tpl), Value::Map(vars)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::render_template(tpl, vars)))
        }
        "log_info" => {
            let (Value::Str(msg), Value::Map(fields)) = (&args[0], &args[1]) else { unreachable!() };
            crate::stdlib_pure::emit_log(vm, "INFO", msg, fields);
            Ok(Value::Unit)
        }
        "log_warn" => {
            let (Value::Str(msg), Value::Map(fields)) = (&args[0], &args[1]) else { unreachable!() };
            crate::stdlib_pure::emit_log(vm, "WARN", msg, fields);
            Ok(Value::Unit)
        }
        "log_error" => {
            let (Value::Str(msg), Value::Map(fields)) = (&args[0], &args[1]) else { unreachable!() };
            crate::stdlib_pure::emit_log(vm, "ERROR", msg, fields);
            Ok(Value::Unit)
        }
        "uuid_v4" => {
            if let Some(ref mut rep) = vm.replayer {
                let ev = rep.next_event("uuid", "uuid_v4", b"", span)?;
                return crate::trace::TraceReplayer::decode_value(
                    &ev,
                    &FlowType::result(FlowType::Str, FlowType::Str),
                    &vm.record_fields,
                    vm.result_type_id,
                    span,
                );
            }
            let (is_ok, val) = match crate::stdlib_pure::uuid_v4() {
                Ok(id) => (true, vm.make_ok(Value::Str(id))),
                Err(e) => (false, vm.make_err(e)),
            };
            if let Some(ref mut rec) = vm.recorder {
                rec.record_value("uuid", "uuid_v4", b"", is_ok, &val);
            }
            Ok(val)
        }
        "uuid_v7" => {
            if let Some(ref mut rep) = vm.replayer {
                let ev = rep.next_event("uuid", "uuid_v7", b"", span)?;
                return crate::trace::TraceReplayer::decode_value(
                    &ev,
                    &FlowType::result(FlowType::Str, FlowType::Str),
                    &vm.record_fields,
                    vm.result_type_id,
                    span,
                );
            }
            let (is_ok, val) = match crate::stdlib_pure::uuid_v7(vm.now_ms()) {
                Ok(id) => (true, vm.make_ok(Value::Str(id))),
                Err(e) => (false, vm.make_err(e)),
            };
            if let Some(ref mut rec) = vm.recorder {
                rec.record_value("uuid", "uuid_v7", b"", is_ok, &val);
            }
            Ok(val)
        }
        "sha512" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::sha512_hex(s.as_bytes())))
        }
        "hmac_sha256" => {
            let (Value::Str(k), Value::Str(m)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::hmac_sha256_hex(k.as_bytes(), m.as_bytes())))
        }
        "verify_hmac_sha256" => {
            let (Value::Str(k), Value::Str(m), Value::Str(sig)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(Value::Bool(crate::stdlib_pure::verify_hmac_sha256(k, m, sig)))
        }
        "const_time_eq" => {
            let (Value::Str(a), Value::Str(b)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(Value::Bool(crate::stdlib_pure::const_time_eq(a, b)))
        }
        "csv_parse" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match crate::stdlib_pure::csv_parse_rfc4180(s) {
                Ok(parsed) => {
                    let rows = parsed
                        .into_iter()
                        .map(|r| Value::List(r.into_iter().map(Value::Str).collect()))
                        .collect();
                    Ok(vm.make_ok(Value::List(rows)))
                }
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "csv_stringify" => {
            let Value::List(rows) = &args[0] else { unreachable!() };
            match crate::stdlib_pure::csv_stringify(rows) {
                Ok(s) => Ok(Value::Str(s)),
                Err(e) => Err(FlowError::new("RuntimeError", "R999", e, Some(span.clone()))),
            }
        }
        "toml_parse" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match crate::stdlib_pure::toml_parse_flat(s) {
                Ok(m) => Ok(vm.make_ok(Value::Map(m))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "toml_get_str" => {
            let (Value::Str(s), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match crate::stdlib_pure::toml_parse_flat(s) {
                Ok(m) => match m.get(k) {
                    Some(v) => Ok(vm.make_ok(v.clone())),
                    None => Ok(vm.make_err(format!("Missing TOML key: {:?}", k))),
                },
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "toml_get_int" => {
            let (Value::Str(s), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match crate::stdlib_pure::toml_parse_flat(s) {
                Ok(m) => match m.get(k) {
                    Some(Value::Str(raw)) => match raw.replace('_', "").parse::<i64>() {
                        Ok(n) => Ok(vm.make_ok(Value::Int(n))),
                        Err(_) => Ok(vm.make_err(format!("TOML key {:?} is not an Int: {:?}", k, raw))),
                    },
                    _ => Ok(vm.make_err(format!("Missing TOML key: {:?}", k))),
                },
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "yaml_parse" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            match crate::stdlib_pure::yaml_parse_flat(s) {
                Ok(m) => Ok(vm.make_ok(Value::Map(m))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "yaml_stringify" => {
            let Value::Map(m) = &args[0] else { unreachable!() };
            Ok(Value::Str(crate::stdlib_pure::yaml_stringify(m)))
        }
        "env_get" => {
            let Value::Str(k) = &args[0] else { unreachable!() };
            if let Some(ref venv) = vm.virtual_env {
                return Ok(match venv.env.get(k) {
                    Some(v) => vm.make_ok(Value::Str(v.clone())),
                    None => vm.make_err(format!("VirtualEnv: env var not set {:?}", k)),
                });
            }
            if let Some(ref mut rep) = vm.replayer {
                let ev = rep.next_event("env.read", k, k.as_bytes(), span)?;
                return crate::trace::TraceReplayer::decode_value(
                    &ev,
                    &FlowType::result(FlowType::Str, FlowType::Str),
                    &vm.record_fields,
                    vm.result_type_id,
                    span,
                );
            }
            let (is_ok, val) = if let Some(msg) = vm.policy.check_env(k) {
                (false, vm.make_err(msg))
            } else {
                match std::env::var(k) {
                    Ok(v) => (true, vm.make_ok(Value::Str(v))),
                    Err(_) => (false, vm.make_err(format!("Environment variable not set: {:?}", k))),
                }
            };
            if let Some(ref mut rec) = vm.recorder {
                rec.record_value("env.read", k, k.as_bytes(), is_ok, &val);
            }
            Ok(val)
        }
        "http_get" => {
            let Value::Str(url) = &args[0] else { unreachable!() };
            std_http_get_impl(vm, url, span)
        }
        "http_post" => {
            let (Value::Str(url), Value::Str(body), Value::Str(ct)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            std_http_post_impl(vm, url, body, ct, span)
        }
        "http_request" => {
            let (Value::Str(method), Value::Str(url), Value::Str(body), Value::Str(ct)) = (&args[0], &args[1], &args[2], &args[3]) else { unreachable!() };
            std_http_request_impl(vm, method, url, body, ct, span)
        }
        "http_get_headers" => {
            let (Value::Str(url), Value::Map(hdrs)) = (&args[0], &args[1]) else { unreachable!() };
            std_http_get_headers_impl(vm, url, hdrs, span)
        }
        "http_post_json" => {
            let (Value::Str(url), Value::Str(body), Value::Map(hdrs)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            std_http_post_json_impl(vm, url, body, hdrs, span)
        }
        "http_fetch" => {
            let (Value::Str(method), Value::Str(url), Value::Map(hdrs), Value::Str(body)) = (&args[0], &args[1], &args[2], &args[3]) else { unreachable!() };
            std_http_fetch_impl(vm, method, url, hdrs, body, span)
        }
        "http_fetch_retry" => {
            let (Value::Str(method), Value::Str(url), Value::Map(hdrs), Value::Str(body), Value::Int(attempts)) =
                (&args[0], &args[1], &args[2], &args[3], &args[4])
            else {
                unreachable!()
            };
            std_http_fetch_retry_impl(vm, method, url, hdrs, body, *attempts, span)
        }
        "resp_json" => {
            let (Value::Int(status), Value::Str(body)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_pure::make_http_resp(*status, "application/json; charset=utf-8", body))
        }
        "resp_text" => {
            let (Value::Int(status), Value::Str(body)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_pure::make_http_resp(*status, "text/plain; charset=utf-8", body))
        }
        "resp_with_cors" => {
            let Value::Str(origin) = &args[1] else { unreachable!() };
            crate::stdlib_pure::resp_with_cors(&args[0], origin)
                .map_err(|msg| FlowError::new("RuntimeError", "R001", msg, Some(span.clone())))
        }
        "resp_sse" => {
            let Value::List(evs) = &args[0] else { unreachable!() };
            Ok(crate::stdlib_pure::make_sse_resp(evs))
        }
        "http_batch" => {
            let (Value::List(raw_urls), Value::Int(conc)) = (&args[0], &args[1]) else { unreachable!() };
            std_http_batch_impl(vm, raw_urls, *conc, span)
        }
        "regex_match" => {
            let (Value::Str(pat), Value::Str(text)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_ext::regex_match(vm, pat, text))
        }
        "regex_find" => {
            let (Value::Str(pat), Value::Str(text)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_ext::regex_find(vm, pat, text))
        }
        "regex_find_all" => {
            let (Value::Str(pat), Value::Str(text)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_ext::regex_find_all(vm, pat, text))
        }
        "regex_replace" => {
            let (Value::Str(pat), Value::Str(text), Value::Str(repl)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(crate::stdlib_ext::regex_replace(vm, pat, text, repl))
        }
        "regex_captures" => {
            let (Value::Str(pat), Value::Str(text)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_ext::regex_captures(vm, pat, text))
        }
        "db_exec" => {
            let (Value::Str(path), Value::Str(sql)) = (&args[0], &args[1]) else { unreachable!() };
            if let Some(ref mut venv) = vm.virtual_env {
                if venv.dry_run_mode {
                    venv.record_journal(format!(
                        "{{\"kind\":\"db.exec\",\"target\":{},\"sql\":{}}}",
                        crate::error::json_escape(path),
                        crate::error::json_escape(sql)
                    ));
                    return Ok(vm.make_ok(Value::Int(0)));
                }
            }
            Ok(crate::stdlib_ext::db_exec(vm, path, sql))
        }
        "db_query" => {
            let (Value::Str(path), Value::Str(sql)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_ext::db_query(vm, path, sql))
        }
        "db_exec_params" => {
            let (Value::Str(path), Value::Str(sql), Value::List(params)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            if let Some(ref mut venv) = vm.virtual_env {
                if venv.dry_run_mode {
                    venv.record_journal(format!(
                        "{{\"kind\":\"db.exec\",\"target\":{},\"sql\":{},\"param_count\":{}}}",
                        crate::error::json_escape(path),
                        crate::error::json_escape(sql),
                        params.len()
                    ));
                    return Ok(vm.make_ok(Value::Int(0)));
                }
            }
            Ok(crate::stdlib_ext::db_exec_params(vm, path, sql, params))
        }
        "db_query_params" => {
            let (Value::Str(path), Value::Str(sql), Value::List(params)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(crate::stdlib_ext::db_query_params(vm, path, sql, params))
        }
        "wasm_call_i64" => {
            let (Value::Str(path), Value::Str(func), Value::List(xs)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(crate::stdlib_ext::wasm_call_i64(vm, path, func, xs))
        }
        "wasm_call_str" => {
            let (Value::Str(path), Value::Str(func), Value::Str(input)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(crate::stdlib_ext::wasm_call_str(vm, path, func, input))
        }
        "wasm_call_f64" => {
            let (Value::Str(path), Value::Str(func), Value::List(wargs)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(crate::stdlib_ext::wasm_call_f64(vm, path, func, wargs))
        }
        "wasm_call_f64_list" => {
            let (Value::Str(path), Value::Str(func), Value::List(input)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(crate::stdlib_ext::wasm_call_f64_list(vm, path, func, input))
        }
        "wasm_call_bytes" => {
            let (Value::Str(path), Value::Str(func), Value::List(input)) = (&args[0], &args[1], &args[2]) else { unreachable!() };
            Ok(crate::stdlib_ext::wasm_call_bytes(vm, path, func, input))
        }
        "cosine_similarity" => {
            let (Value::List(a), Value::List(b)) = (&args[0], &args[1]) else { unreachable!() };
            Ok(crate::stdlib_ext::cosine_similarity(vm, a, b))
        }
        "ai_complete" => {
            let (Value::Str(ep), Value::Str(key), Value::Str(model), Value::Str(prompt)) = (&args[0], &args[1], &args[2], &args[3]) else { unreachable!() };
            Ok(crate::stdlib_ext::ai_complete(vm, ep, key, model, prompt))
        }
        "ai_json" => {
            let (Value::Str(ep), Value::Str(key), Value::Str(model), Value::Str(prompt)) = (&args[0], &args[1], &args[2], &args[3]) else { unreachable!() };
            Ok(crate::stdlib_ext::ai_json(vm, ep, key, model, prompt))
        }
        "json_valid" => {
            let Value::Str(s) = &args[0] else { unreachable!() };
            Ok(Value::Bool(parse_json(s).is_ok()))
        }
        "json_get_str" => {
            let (Value::Str(s), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match get_json_key(s, k) {
                Ok(JsonVal::Str(v)) => Ok(vm.make_ok(Value::Str(v))),
                Ok(_) => Ok(vm.make_err(format!("JSON key {:?} is not a String", k))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "json_get_int" => {
            let (Value::Str(s), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match get_json_key(s, k) {
                Ok(JsonVal::Int(v)) => Ok(vm.make_ok(Value::Int(v))),
                Ok(_) => Ok(vm.make_err(format!("JSON key {:?} is not an Int", k))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "json_get_float" => {
            let (Value::Str(s), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match get_json_key(s, k) {
                Ok(JsonVal::Float(v)) => Ok(vm.make_ok(Value::Float(v))),
                Ok(JsonVal::Int(v)) => Ok(vm.make_ok(Value::Float(v as f64))),
                Ok(_) => Ok(vm.make_err(format!("JSON key {:?} is not a Float", k))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "json_get_bool" => {
            let (Value::Str(s), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match get_json_key(s, k) {
                Ok(JsonVal::Bool(v)) => Ok(vm.make_ok(Value::Bool(v))),
                Ok(_) => Ok(vm.make_err(format!("JSON key {:?} is not a Bool", k))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "json_stringify" => {
            let s = crate::interop::value_to_json(&args[0]);
            vm.charge_alloc(s.len() as u64, span)?;
            Ok(Value::Str(s))
        }
        "json_get_list_str" => {
            let (Value::Str(s), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match get_json_key(s, k) {
                Ok(JsonVal::Arr(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for it in items {
                        match it {
                            JsonVal::Str(v) => out.push(Value::Str(v)),
                            _ => return Ok(vm.make_err(format!("JSON list {:?} contains non-String element", k))),
                        }
                    }
                    Ok(vm.make_ok(Value::List(out)))
                }
                Ok(_) => Ok(vm.make_err(format!("JSON key {:?} is not a List", k))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        "json_get_list_int" => {
            let (Value::Str(s), Value::Str(k)) = (&args[0], &args[1]) else { unreachable!() };
            match get_json_key(s, k) {
                Ok(JsonVal::Arr(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for it in items {
                        match it {
                            JsonVal::Int(v) => out.push(Value::Int(v)),
                            _ => return Ok(vm.make_err(format!("JSON list {:?} contains non-Int element", k))),
                        }
                    }
                    Ok(vm.make_ok(Value::List(out)))
                }
                Ok(_) => Ok(vm.make_err(format!("JSON key {:?} is not a List", k))),
                Err(e) => Ok(vm.make_err(e)),
            }
        }
        _ => Err(FlowError::new("RuntimeError", "R999", format!("Unknown builtin '{}'", name), Some(span.clone()))),
    }
}

// ==================== Minimal Zero-Dep JSON Parser ====================

#[derive(Debug, Clone)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(HashMap<String, JsonVal>),
}

const MAX_JSON_DEPTH: usize = 64;

struct JsonParser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

impl JsonParser {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && matches!(self.chars[self.pos], ' ' | '\t' | '\r' | '\n') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn parse_val(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some('"') => Ok(JsonVal::Str(self.parse_str()?)),
            Some('{') => self.parse_obj(),
            Some('[') => self.parse_arr(),
            Some('t') => self.expect_lit("true", JsonVal::Bool(true)),
            Some('f') => self.expect_lit("false", JsonVal::Bool(false)),
            Some('n') => self.expect_lit("null", JsonVal::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.parse_num(),
            _ => Err("Invalid JSON value".to_string()),
        }
    }
    fn expect_lit(&mut self, lit: &str, val: JsonVal) -> Result<JsonVal, String> {
        for ch in lit.chars() {
            if self.next() != Some(ch) {
                return Err(format!("Expected {}", lit));
            }
        }
        Ok(val)
    }
    fn parse_str(&mut self) -> Result<String, String> {
        self.next();
        let mut s = String::new();
        while let Some(c) = self.next() {
            if c == '"' {
                return Ok(s);
            }
            if c == '\\' {
                match self.next() {
                    Some('"') => s.push('"'),
                    Some('\\') => s.push('\\'),
                    Some('/') => s.push('/'),
                    Some('n') => s.push('\n'),
                    Some('r') => s.push('\r'),
                    Some('t') => s.push('\t'),
                    Some('b') => s.push('\u{0008}'),
                    Some('f') => s.push('\u{000c}'),
                    Some('u') => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.next() != Some('\\') || self.next() != Some('u') {
                                return Err("Unpaired high surrogate in JSON string".to_string());
                            }
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("Invalid low surrogate in JSON string".to_string());
                            }
                            let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| "Invalid surrogate pair in JSON string".to_string())?;
                            s.push(ch);
                        } else {
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("Invalid unicode scalar in JSON: \\u{:04X}", code))?;
                            s.push(ch);
                        }
                    }
                    _ => return Err("Invalid escape in JSON string".to_string()),
                }
            } else {
                s.push(c);
            }
        }
        Err("Unterminated JSON string".to_string())
    }
    fn parse_hex4(&mut self) -> Result<u32, String> {
        let mut hex = String::with_capacity(4);
        for _ in 0..4 {
            hex.push(self.next().ok_or_else(|| "Incomplete \\uXXXX escape".to_string())?);
        }
        u32::from_str_radix(&hex, 16)
            .map_err(|_| format!("Invalid \\u escape: {:?}", hex))
    }
    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.next();
        }
        while self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            self.next();
        }
        let mut is_float = false;
        if self.peek() == Some('.') {
            is_float = true;
            self.next();
            while self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                self.next();
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            is_float = true;
            self.next();
            if matches!(self.peek(), Some('+' | '-')) {
                self.next();
            }
            while self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                self.next();
            }
        }
        let raw: String = self.chars[start..self.pos].iter().collect();
        if is_float {
            raw.parse::<f64>().map(JsonVal::Float).map_err(|_| "Invalid JSON float".to_string())
        } else {
            raw.parse::<i64>().map(JsonVal::Int).map_err(|_| "Invalid JSON int".to_string())
        }
    }
    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeded ({})", MAX_JSON_DEPTH));
        }
        self.next();
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.next();
            self.depth -= 1;
            return Ok(JsonVal::Arr(out));
        }
        loop {
            out.push(self.parse_val()?);
            self.skip_ws();
            match self.next() {
                Some(',') => continue,
                Some(']') => {
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(out));
                }
                _ => return Err("Expected ',' or ']' in JSON array".to_string()),
            }
        }
    }
    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeded ({})", MAX_JSON_DEPTH));
        }
        self.next();
        let mut map = HashMap::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.next();
            self.depth -= 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some('"') {
                return Err("Expected string key in JSON object".to_string());
            }
            let key = self.parse_str()?;
            self.skip_ws();
            if self.next() != Some(':') {
                return Err("Expected ':' in JSON object".to_string());
            }
            let val = self.parse_val()?;
            map.insert(key, val);
            self.skip_ws();
            match self.next() {
                Some(',') => continue,
                Some('}') => {
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("Expected ',' or '}' in JSON object".to_string()),
            }
        }
    }
}

pub fn parse_json(text: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser { chars: text.chars().collect(), pos: 0, depth: 0 };
    let v = p.parse_val()?;
    p.skip_ws();
    if p.pos != p.chars.len() {
        return Err("Trailing characters in JSON".to_string());
    }
    Ok(v)
}

fn get_json_key(text: &str, key: &str) -> Result<JsonVal, String> {
    match parse_json(text)? {
        JsonVal::Obj(mut map) => map.remove(key).ok_or_else(|| format!("Missing JSON key: {:?}", key)),
        _ => Err("Expected JSON object".to_string()),
    }
}

// ==================== Minimal Pure-Rust SHA-256 ====================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    crate::stdlib_pure::hex_encode(&sha256_bytes(data))
}

#[inline(never)]
fn std_list_dir_impl(vm: &mut FlowVM, p: &str, span: &SourceSpan) -> Result<Value, FlowError> {
    if let Some(ref venv) = vm.virtual_env {
        let prefix = p.replace('\\', "/");
        let prefix_slash = if prefix.is_empty() || prefix == "." || prefix == "./" {
            String::new()
        } else if prefix.ends_with('/') {
            prefix
        } else {
            format!("{}/", prefix)
        };
        let mut names: Vec<Value> = venv
            .fs
            .keys()
            .filter_map(|k| {
                if prefix_slash.is_empty() {
                    Some(Value::Str(k.clone()))
                } else {
                    k.strip_prefix(&prefix_slash).map(|rest| Value::Str(rest.to_string()))
                }
            })
            .collect();
        names.sort_by(|a, b| a.format_flow().cmp(&b.format_flow()));
        return Ok(vm.make_ok(Value::List(names)));
    }
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("fs.list_dir", p, p.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::List(Box::new(FlowType::Str)), FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    let (is_ok, val) = if let Some(msg) = vm.policy.check_read(p) {
        (false, vm.make_err(msg))
    } else {
        match fs::read_dir(p) {
            Ok(entries) => {
                let mut names = Vec::new();
                for ent in entries {
                    if let Ok(e) = ent {
                        if let Some(n) = e.file_name().to_str() {
                            names.push(n.to_string());
                        }
                    }
                }
                names.sort();
                (true, vm.make_ok(Value::List(names.into_iter().map(Value::Str).collect())))
            }
            Err(e) => (false, vm.make_err(e.to_string())),
        }
    };
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("fs.list_dir", p, p.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_read_file_impl(vm: &mut FlowVM, p: &str, span: &SourceSpan) -> Result<Value, FlowError> {
    if let Some(ref venv) = vm.virtual_env {
        let norm = p.replace('\\', "/");
        if venv.tombstones.contains(&norm) || venv.tombstones.contains(p) {
            return Ok(vm.make_err(format!("VirtualEnv: file deleted {:?}", p)));
        }
        if let Some(s) = venv.fs.get(&norm).or_else(|| venv.fs.get(p)) {
            return Ok(vm.make_ok(Value::Str(s.clone())));
        }
        if !venv.dry_run_mode {
            return Ok(vm.make_err(format!("VirtualEnv: file not found {:?}", p)));
        }
        // In dry_run, fall through to read real disk ONLY if outer policy allows fs.read.
    }
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("fs.read", p, p.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Str, FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    let (is_ok, val) = if let Some(msg) = vm.policy.check_read(p) {
        (false, vm.make_err(msg))
    } else {
        match fs::read_to_string(p) {
            Ok(s) => (true, vm.make_ok(Value::Str(s))),
            Err(e) => (false, vm.make_err(e.to_string())),
        }
    };
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("fs.read", p, p.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_write_file_impl(vm: &mut FlowVM, p: &str, content: &str) -> Result<Value, FlowError> {
    if let Some(ref mut venv) = vm.virtual_env {
        let norm = p.replace('\\', "/");
        venv.tombstones.remove(&norm);
        venv.tombstones.remove(p);
        venv.fs.insert(norm.clone(), content.to_string());
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"fs.write\",\"target\":{},\"bytes\":{}}}",
                crate::error::json_escape(&norm),
                content.len()
            ));
        }
        return Ok(vm.make_ok(Value::Unit));
    }
    if let Some(msg) = vm.policy.check_write(p) {
        return Ok(vm.make_err(msg));
    }
    let path = Path::new(p);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    match fs::write(path, content) {
        Ok(()) => Ok(vm.make_ok(Value::Unit)),
        Err(e) => Ok(vm.make_err(e.to_string())),
    }
}

#[inline(never)]
fn std_exists_impl(vm: &mut FlowVM, p: &str, span: &SourceSpan) -> Result<Value, FlowError> {
    if let Some(ref venv) = vm.virtual_env {
        let norm = p.replace('\\', "/");
        if venv.tombstones.contains(&norm) || venv.tombstones.contains(p) {
            return Ok(vm.make_ok(Value::Bool(false)));
        }
        if venv.fs.contains_key(&norm) || venv.fs.contains_key(p) {
            return Ok(vm.make_ok(Value::Bool(true)));
        }
        if !venv.dry_run_mode {
            return Ok(vm.make_ok(Value::Bool(false)));
        }
    }
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("fs.exists", p, p.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Bool, FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    let (is_ok, val) = if let Some(msg) = vm.policy.check_read(p) {
        (false, vm.make_err(msg))
    } else {
        (true, vm.make_ok(Value::Bool(Path::new(p).exists())))
    };
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("fs.exists", p, p.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_mkdir_all_impl(vm: &mut FlowVM, p: &str) -> Result<Value, FlowError> {
    if let Some(ref mut venv) = vm.virtual_env {
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"fs.mkdir\",\"target\":{}}}",
                crate::error::json_escape(&p.replace('\\', "/"))
            ));
        }
        return Ok(vm.make_ok(Value::Unit));
    }
    if let Some(msg) = vm.policy.check_write(p) {
        return Ok(vm.make_err(msg));
    }
    match fs::create_dir_all(p) {
        Ok(()) => Ok(vm.make_ok(Value::Unit)),
        Err(e) => Ok(vm.make_err(e.to_string())),
    }
}

#[inline(never)]
fn std_remove_file_impl(vm: &mut FlowVM, p: &str) -> Result<Value, FlowError> {
    if let Some(ref mut venv) = vm.virtual_env {
        let norm = p.replace('\\', "/");
        venv.fs.remove(&norm);
        venv.fs.remove(p);
        venv.tombstones.insert(norm.clone());
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"fs.remove\",\"target\":{}}}",
                crate::error::json_escape(&norm)
            ));
        }
        return Ok(vm.make_ok(Value::Unit));
    }
    if let Some(msg) = vm.policy.check_write(p) {
        return Ok(vm.make_err(msg));
    }
    match fs::remove_file(p) {
        Ok(()) => Ok(vm.make_ok(Value::Unit)),
        Err(e) => Ok(vm.make_err(e.to_string())),
    }
}

#[inline(never)]
fn std_http_get_impl(vm: &mut FlowVM, url: &str, span: &SourceSpan) -> Result<Value, FlowError> {
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("net.http", url, url.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Str, FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    if let Some(ref mut venv) = vm.virtual_env {
        if let Some(body) = venv.http.get(url).cloned() {
            return Ok(vm.make_ok(Value::Str(body)));
        }
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"net.http\",\"method\":\"GET\",\"url\":{}}}",
                crate::error::json_escape(url)
            ));
            return Ok(vm.make_ok(Value::Str(String::new())));
        }
        return Ok(vm.make_err(format!("VirtualEnv: unmocked HTTP GET {:?}", url)));
    }
    let val = crate::stdlib_ext::http_get(vm, url);
    let is_ok = matches!(&val, Value::Variant { tag: 0, .. });
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("net.http", url, url.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_http_post_impl(vm: &mut FlowVM, url: &str, body: &str, ct: &str, span: &SourceSpan) -> Result<Value, FlowError> {
    let req_key = format!("POST\0{}\0{}\0{}", url, ct, body);
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("net.http", url, req_key.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Str, FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    if let Some(ref mut venv) = vm.virtual_env {
        if let Some(resp) = venv.http.get(url).cloned() {
            return Ok(vm.make_ok(Value::Str(resp)));
        }
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"net.http\",\"method\":\"POST\",\"url\":{},\"bytes\":{}}}",
                crate::error::json_escape(url),
                body.len()
            ));
            return Ok(vm.make_ok(Value::Str(String::new())));
        }
        return Ok(vm.make_err(format!("VirtualEnv: unmocked HTTP POST {:?}", url)));
    }
    let val = crate::stdlib_ext::http_post(vm, url, body, ct);
    let is_ok = matches!(&val, Value::Variant { tag: 0, .. });
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("net.http", url, req_key.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_http_request_impl(vm: &mut FlowVM, method: &str, url: &str, body: &str, ct: &str, span: &SourceSpan) -> Result<Value, FlowError> {
    let req_key = format!("{}\0{}\0{}\0{}", method, url, ct, body);
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("net.http", url, req_key.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Str, FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    if let Some(ref mut venv) = vm.virtual_env {
        if let Some(resp) = venv.http.get(url).cloned() {
            return Ok(vm.make_ok(Value::Str(resp)));
        }
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"net.http\",\"method\":{},\"url\":{},\"bytes\":{}}}",
                crate::error::json_escape(method),
                crate::error::json_escape(url),
                body.len()
            ));
            return Ok(vm.make_ok(Value::Str(String::new())));
        }
        return Ok(vm.make_err(format!("VirtualEnv: unmocked HTTP {} {:?}", method, url)));
    }
    let val = crate::stdlib_ext::http_request(vm, method, url, body, ct);
    let is_ok = matches!(&val, Value::Variant { tag: 0, .. });
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("net.http", url, req_key.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

fn collect_str_headers(hdrs: &BTreeMap<String, Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in hdrs {
        if let Value::Str(s) = v {
            out.insert(k.clone(), s.clone());
        }
    }
    out
}

fn canonical_http_key(method: &str, url: &str, hdrs: &BTreeMap<String, String>, body: &str) -> String {
    let mut key = format!("{}\0{}\0", method.to_ascii_uppercase(), url);
    for (k, v) in hdrs {
        key.push_str(k);
        key.push('=');
        key.push_str(v);
        key.push('\n');
    }
    key.push('\0');
    key.push_str(body);
    key
}

#[inline(never)]
fn std_http_get_headers_impl(
    vm: &mut FlowVM,
    url: &str,
    raw_hdrs: &BTreeMap<String, Value>,
    span: &SourceSpan,
) -> Result<Value, FlowError> {
    let hdrs = collect_str_headers(raw_hdrs);
    let req_key = canonical_http_key("GET", url, &hdrs, "");
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("net.http", url, req_key.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Str, FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    if let Some(ref mut venv) = vm.virtual_env {
        if let Some(resp) = venv.http.get(url).cloned() {
            return Ok(vm.make_ok(Value::Str(resp)));
        }
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"net.http\",\"method\":\"GET\",\"url\":{}}}",
                crate::error::json_escape(url)
            ));
            return Ok(vm.make_ok(Value::Str(String::new())));
        }
        return Ok(vm.make_err(format!("VirtualEnv: unmocked HTTP GET {:?}", url)));
    }
    let val = crate::stdlib_ext::http_get_headers(vm, url, &hdrs);
    let is_ok = matches!(&val, Value::Variant { tag: 0, .. });
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("net.http", url, req_key.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_http_post_json_impl(
    vm: &mut FlowVM,
    url: &str,
    body: &str,
    raw_hdrs: &BTreeMap<String, Value>,
    span: &SourceSpan,
) -> Result<Value, FlowError> {
    let hdrs = collect_str_headers(raw_hdrs);
    let req_key = canonical_http_key("POST", url, &hdrs, body);
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("net.http", url, req_key.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Str, FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    if let Some(ref mut venv) = vm.virtual_env {
        if let Some(resp) = venv.http.get(url).cloned() {
            return Ok(vm.make_ok(Value::Str(resp)));
        }
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"net.http\",\"method\":\"POST\",\"url\":{},\"bytes\":{}}}",
                crate::error::json_escape(url),
                body.len()
            ));
            return Ok(vm.make_ok(Value::Str(String::new())));
        }
        return Ok(vm.make_err(format!("VirtualEnv: unmocked HTTP POST {:?}", url)));
    }
    let val = crate::stdlib_ext::http_post_json(vm, url, body, &hdrs);
    let is_ok = matches!(&val, Value::Variant { tag: 0, .. });
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("net.http", url, req_key.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_http_fetch_impl(
    vm: &mut FlowVM,
    method: &str,
    url: &str,
    raw_hdrs: &BTreeMap<String, Value>,
    body: &str,
    span: &SourceSpan,
) -> Result<Value, FlowError> {
    let hdrs = collect_str_headers(raw_hdrs);
    let req_key = canonical_http_key(method, url, &hdrs, body);
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("net.http", url, req_key.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Map(Box::new(FlowType::Str)), FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    if let Some(ref mut venv) = vm.virtual_env {
        if let Some(resp) = venv.http.get(url) {
            let ct = if resp.trim_start().starts_with('{') || resp.trim_start().starts_with('[') {
                "application/json"
            } else {
                "text/plain"
            };
            let mut m = BTreeMap::new();
            m.insert("status".to_string(), Value::Str("200".to_string()));
            m.insert("body".to_string(), Value::Str(resp.clone()));
            m.insert("content_type".to_string(), Value::Str(ct.to_string()));
            m.insert("ok".to_string(), Value::Str("true".to_string()));
            return Ok(vm.make_ok(Value::Map(m)));
        }
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"net.http\",\"method\":{},\"url\":{},\"bytes\":{}}}",
                crate::error::json_escape(method),
                crate::error::json_escape(url),
                body.len()
            ));
            let mut m = BTreeMap::new();
            m.insert("status".to_string(), Value::Str("200".to_string()));
            m.insert("body".to_string(), Value::Str(String::new()));
            m.insert("content_type".to_string(), Value::Str("text/plain".to_string()));
            m.insert("ok".to_string(), Value::Str("true".to_string()));
            return Ok(vm.make_ok(Value::Map(m)));
        }
        return Ok(vm.make_err(format!("VirtualEnv: unmocked HTTP {} {:?}", method, url)));
    }
    let val = crate::stdlib_ext::http_fetch(vm, method, url, &hdrs, body);
    let is_ok = matches!(&val, Value::Variant { tag: 0, .. });
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("net.http", url, req_key.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_http_fetch_retry_impl(
    vm: &mut FlowVM,
    method: &str,
    url: &str,
    raw_hdrs: &BTreeMap<String, Value>,
    body: &str,
    max_attempts: i64,
    span: &SourceSpan,
) -> Result<Value, FlowError> {
    let hdrs = collect_str_headers(raw_hdrs);
    let req_key = canonical_http_key(method, url, &hdrs, body);
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("net.http", url, req_key.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::Map(Box::new(FlowType::Str)), FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    if let Some(ref mut venv) = vm.virtual_env {
        if let Some(resp) = venv.http.get(url) {
            let ct = if resp.trim_start().starts_with('{') || resp.trim_start().starts_with('[') {
                "application/json"
            } else {
                "text/plain"
            };
            let mut m = BTreeMap::new();
            m.insert("status".to_string(), Value::Str("200".to_string()));
            m.insert("body".to_string(), Value::Str(resp.clone()));
            m.insert("content_type".to_string(), Value::Str(ct.to_string()));
            m.insert("ok".to_string(), Value::Str("true".to_string()));
            return Ok(vm.make_ok(Value::Map(m)));
        }
        if venv.dry_run_mode {
            venv.record_journal(format!(
                "{{\"kind\":\"net.http\",\"method\":{},\"url\":{},\"bytes\":{}}}",
                crate::error::json_escape(method),
                crate::error::json_escape(url),
                body.len()
            ));
            let mut m = BTreeMap::new();
            m.insert("status".to_string(), Value::Str("200".to_string()));
            m.insert("body".to_string(), Value::Str(String::new()));
            m.insert("content_type".to_string(), Value::Str("text/plain".to_string()));
            m.insert("ok".to_string(), Value::Str("true".to_string()));
            return Ok(vm.make_ok(Value::Map(m)));
        }
        return Ok(vm.make_err(format!("VirtualEnv: unmocked HTTP {} {:?}", method, url)));
    }
    let val = crate::stdlib_ext::http_fetch_retry(vm, method, url, &hdrs, body, max_attempts);
    let is_ok = matches!(&val, Value::Variant { tag: 0, .. });
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("net.http", url, req_key.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

#[inline(never)]
fn std_http_batch_impl(
    vm: &mut FlowVM,
    raw_urls: &[Value],
    max_concurrency: i64,
    span: &SourceSpan,
) -> Result<Value, FlowError> {
    let urls: Vec<String> = raw_urls.iter().map(|v| v.format_flow()).collect();
    // Charge fuel proportional to batch size so loops cannot bypass R007.
    let fuel_cost = (urls.len() as u64).saturating_mul(100);
    if vm.remaining_steps < fuel_cost {
        return Err(FlowError::new(
            "RuntimeError",
            "R007",
            "Execution step limit exceeded during http_batch (--max-steps)",
            Some(span.clone()),
        ));
    }
    if vm.remaining_steps != u64::MAX {
        vm.remaining_steps -= fuel_cost;
        vm.steps_executed = vm.steps_executed.saturating_add(fuel_cost);
    }
    let req_key = format!("BATCH:{}:{}", max_concurrency, urls.join("|"));
    if let Some(ref mut rep) = vm.replayer {
        let ev = rep.next_event("net.http", "batch", req_key.as_bytes(), span)?;
        return crate::trace::TraceReplayer::decode_value(
            &ev,
            &FlowType::result(FlowType::List(Box::new(FlowType::Map(Box::new(FlowType::Str)))), FlowType::Str),
            &vm.record_fields,
            vm.result_type_id,
            span,
        );
    }
    if let Some(ref mut venv) = vm.virtual_env {
        let mut out = Vec::with_capacity(urls.len());
        for u in &urls {
            let mut m = BTreeMap::new();
            m.insert("url".to_string(), Value::Str(u.clone()));
            if let Some(resp) = venv.http.get(u) {
                let ct = if resp.trim_start().starts_with('{') || resp.trim_start().starts_with('[') {
                    "application/json"
                } else {
                    "text/plain"
                };
                m.insert("ok".to_string(), Value::Str("true".to_string()));
                m.insert("status".to_string(), Value::Str("200".to_string()));
                m.insert("body".to_string(), Value::Str(resp.clone()));
                m.insert("content_type".to_string(), Value::Str(ct.to_string()));
            } else if venv.dry_run_mode {
                venv.record_journal(format!(
                    "{{\"kind\":\"net.http\",\"method\":\"GET\",\"url\":{}}}",
                    crate::error::json_escape(u)
                ));
                m.insert("ok".to_string(), Value::Str("true".to_string()));
                m.insert("status".to_string(), Value::Str("200".to_string()));
                m.insert("body".to_string(), Value::Str(String::new()));
                m.insert("content_type".to_string(), Value::Str("text/plain".to_string()));
            } else {
                m.insert("ok".to_string(), Value::Str("false".to_string()));
                m.insert("status".to_string(), Value::Str("0".to_string()));
                m.insert("body".to_string(), Value::Str(String::new()));
                m.insert("content_type".to_string(), Value::Str(String::new()));
                m.insert("error".to_string(), Value::Str(format!("VirtualEnv: unmocked HTTP GET {:?}", u)));
            }
            out.push(Value::Map(m));
        }
        return Ok(vm.make_ok(Value::List(out)));
    }
    let val = crate::stdlib_ext::http_batch(vm, &urls, max_concurrency);
    let is_ok = matches!(&val, Value::Variant { tag: 0, .. });
    if let Some(ref mut rec) = vm.recorder {
        rec.record_value("net.http", "batch", req_key.as_bytes(), is_ok, &val);
    }
    Ok(val)
}

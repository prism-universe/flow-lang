//! Live runtime tests for richer `std/wasm` ABI & `wasmi::StoreLimits` OOM guard (`--features wasm`).
//! Uses hand-assembled minimal valid WebAssembly binary modules (zero dev-dependencies).

#![cfg(feature = "wasm")]

use std::fs;
use std::path::PathBuf;

use flow::capabilities::CapabilityPolicy;
use flow::stdlib_ext::{wasm_call_bytes, wasm_call_f64, wasm_call_f64_list, wasm_call_i64};
use flow::vm::{FlowVM, Value};

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("flow_wasm_live_{}", name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

/// Minimal WASM module exporting:
/// - `memory` (1 page initial)
/// - `add_f64(a: f64, b: f64) -> f64`
/// - `double_f64s(ptr: i32, count: i32) -> i64`  (doubles each f64 in-place, returns `(ptr << 32) | count`)
/// - `inc_bytes(ptr: i32, len: i32) -> i64`      (adds 1 to each byte in-place, returns `(ptr << 32) | len`)
/// - `oom_bomb(pages: i32) -> i32`               (calls `memory.grow(pages)`)
fn build_test_wasm() -> Vec<u8> {
    let mut m = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let push_uleb = |out: &mut Vec<u8>, mut v: usize| {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    };
    let push_sec = |out: &mut Vec<u8>, id: u8, body: &[u8]| {
        out.push(id);
        push_uleb(out, body.len());
        out.extend_from_slice(body);
    };

    // Type section (4 types):
    // 0: (f64, f64) -> f64
    // 1: (i32, i32) -> i64
    // 2: (i64) -> i64
    let types = [
        3,
        0x60, 2, 0x7c, 0x7c, 1, 0x7c,
        0x60, 2, 0x7f, 0x7f, 1, 0x7e,
        0x60, 1, 0x7e, 1, 0x7e,
    ];
    push_sec(&mut m, 1, &types);

    // Function section (4 functions): add_f64=0, double_f64s=1, inc_bytes=1, oom_bomb=2
    push_sec(&mut m, 3, &[4, 0, 1, 1, 2]);

    // Memory section (1 memory, min 1 page = 64 KiB)
    push_sec(&mut m, 5, &[1, 0x00, 1]);

    // Export section
    let mut exp = vec![5];
    let add_exp = |buf: &mut Vec<u8>, name: &str, kind: u8, idx: u8| {
        buf.push(name.len() as u8);
        buf.extend_from_slice(name.as_bytes());
        buf.push(kind);
        buf.push(idx);
    };
    add_exp(&mut exp, "memory", 2, 0);
    add_exp(&mut exp, "add_f64", 0, 0);
    add_exp(&mut exp, "double_f64s", 0, 1);
    add_exp(&mut exp, "inc_bytes", 0, 2);
    add_exp(&mut exp, "oom_bomb", 0, 3);
    push_sec(&mut m, 7, &exp);

    // Code section
    let push_fn = |buf: &mut Vec<u8>, locals: &[u8], body: &[u8]| {
        let len = locals.len() + body.len() + 1;
        buf.push(len as u8);
        buf.extend_from_slice(locals);
        buf.extend_from_slice(body);
        buf.push(0x0b); // end
    };
    let mut code = vec![4];
    // fn 0: add_f64(local 0, local 1) -> f64
    push_fn(&mut code, &[0], &[0x20, 0, 0x20, 1, 0xa0]);
    // fn 1: double_f64s(ptr=0, count=1) -> i64; local 2 = i: i32, local 3 = addr: i32
    push_fn(
        &mut code,
        &[1, 2, 0x7f],
        &[
            0x02, 0x40,                         // block
            0x03, 0x40,                         //   loop
            0x20, 2, 0x20, 1, 0x4e,             //     i >= count
            0x0d, 0x01,                         //     br_if 1 (break block)
            0x20, 0, 0x20, 2, 0x41, 8, 0x6c, 0x6a, 0x22, 3, // addr = ptr + i*8 (tee 3)
            0x20, 3, 0x2b, 0x03, 0x00,          //     f64.load(addr)
            0x20, 3, 0x2b, 0x03, 0x00,          //     f64.load(addr)
            0xa0,                               //     f64.add (double)
            0x39, 0x03, 0x00,                   //     f64.store(addr)
            0x20, 2, 0x41, 1, 0x6a, 0x21, 2,    //     i = i + 1
            0x0c, 0x00,                         //     br 0 (continue loop)
            0x0b,                               //   end loop
            0x0b,                               // end block
            0x20, 0, 0xad, 0x42, 0x20, 0x86,    // i64(ptr) << 32
            0x20, 1, 0xad, 0x84,                // | i64(count)
        ],
    );
    // fn 2: inc_bytes(ptr=0, len=1) -> i64; local 2 = i: i32, local 3 = addr: i32
    push_fn(
        &mut code,
        &[1, 2, 0x7f],
        &[
            0x02, 0x40,                         // block
            0x03, 0x40,                         //   loop
            0x20, 2, 0x20, 1, 0x4e,             //     i >= len
            0x0d, 0x01,                         //     br_if 1 (break block)
            0x20, 0, 0x20, 2, 0x6a, 0x22, 3,    //     addr = ptr + i
            0x20, 3, 0x2d, 0x00, 0x00,          //     i32.load8_u(addr)
            0x41, 1, 0x6a,                      //     + 1
            0x3a, 0x00, 0x00,                   //     i32.store8(addr)
            0x20, 2, 0x41, 1, 0x6a, 0x21, 2,    //     i = i + 1
            0x0c, 0x00,                         //     br 0 (continue loop)
            0x0b,                               //   end loop
            0x0b,                               // end block
            0x20, 0, 0xad, 0x42, 0x20, 0x86,    // i64(ptr) << 32
            0x20, 1, 0xad, 0x84,                // | i64(len)
        ],
    );
    // fn 3: oom_bomb(pages: i64) -> i64 (wrap -> memory.grow -> extend_s)
    push_fn(&mut code, &[0], &[0x20, 0, 0xa7, 0x40, 0x00, 0xac]);

    push_sec(&mut m, 10, &code);
    m
}

#[test]
fn test_wasm_f64_list_bytes_and_memory_limiter() {
    let dir = temp_dir("abi");
    let wasm_path = dir.join("kernel.wasm");
    fs::write(&wasm_path, build_test_wasm()).unwrap();
    let wp = wasm_path.to_str().unwrap();

    let policy = CapabilityPolicy::deny_all().with_wasm_dirs(vec![dir.to_str().unwrap().to_string()]);
    let mut out = Vec::new();
    let mut vm = FlowVM::new(policy, &mut out);
    vm.set_wasm_max_mem_bytes(1024 * 1024); // 1 MiB cap!

    // 1. wasm_call_f64
    let r1 = wasm_call_f64(&vm, wp, "add_f64", &[Value::Float(1.5), Value::Float(2.25)]);
    assert_eq!(r1.format_flow(), "Ok(3.75)");

    // 2. wasm_call_f64_list
    let r2 = wasm_call_f64_list(&vm, wp, "double_f64s", &[Value::Float(1.5), Value::Float(-4.0), Value::Float(0.25)]);
    let Value::Variant { tag: 0, payload, .. } = r2 else {
        panic!("expected Ok f64 list, got {}", r2.format_flow());
    };
    assert_eq!(payload.format_flow(), "[3.0, -8.0, 0.5]");

    // 3. wasm_call_bytes
    let r3 = wasm_call_bytes(&vm, wp, "inc_bytes", &[Value::Int(10), Value::Int(20), Value::Int(254)]);
    let Value::Variant { tag: 0, payload, .. } = r3 else {
        panic!("expected Ok bytes, got {}", r3.format_flow());
    };
    assert_eq!(payload.format_flow(), "[11, 21, 255]");

    // 4. Reject out-of-range byte input (> 255).
    assert!(wasm_call_bytes(&vm, wp, "inc_bytes", &[Value::Int(300)]).format_flow().contains("0..=255"));

    // 5. ResourceLimiter blocks memory.grow(1000) (~64 MiB > 1 MiB cap) -> returns -1 cleanly!
    let r4 = wasm_call_i64(&vm, wp, "oom_bomb", &[Value::Int(1000)]);
    assert_eq!(r4.format_flow(), "Ok(-1)", "ResourceLimiter must refuse oversized memory.grow");
}

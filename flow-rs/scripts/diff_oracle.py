"""Differential cross-verification harness: Flow Rust (`flow-rs`) vs frozen Python v0.5 oracle (`flow/`)."""

import os
import subprocess
import sys
import tempfile

FLOW_RS = os.path.abspath("flow-rs/target/release/flow.exe" if os.name == "nt" else "flow-rs/target/release/flow")

CASES = [
    ("arithmetic_and_precedence", "print(str(2 + 3 * 4 - 6 / 2))"),
    ("recursion_fib", """
fn fib(n: Int) -> Int {
  if n <= 1 { n } else { fib(n - 1) + fib(n - 2) }
}
print(str(fib(15)))
"""),
    ("pipelines_and_lambdas", """
fn double(x: Int) -> Int { x * 2 }
let out = 5 |> double |> (|x| => x + 3)
print(str(out))
"""),
    ("records_and_fields", """
type User { name: String, age: Int }
let u = User { name: "Ada", age: 36 }
print(u.name + ":" + str(u.age))
"""),
    ("generic_adt_exhaustive", """
enum Option<T> {
  Some(T)
  None
}
fn unwrap_or(o: Option<Int>, d: Int) -> Int {
  match o {
    Some(v) => v
    None => d
  }
}
print(str(unwrap_or(Some(42), 0)))
print(str(unwrap_or(None, 7)))
"""),
    ("result_try_propagation", """
fn safe_div(a: Int, b: Int) -> Result<Int, String> {
  if b == 0 { Err("div0") } else { Ok(a / b) }
}
fn chain(x: Int) -> Result<Int, String> {
  let a = safe_div(100, x)?
  let b = safe_div(a, 2)?
  Ok(b + 1)
}
print(str(chain(5)))
print(str(chain(0)))
"""),
    ("higher_order_list", """
let xs = [1, 2, 3, 4, 5, 6]
let evens = xs |> filter(|n| => n % 2 == 0)
let sum = evens |> reduce(0, |acc, n| => acc + n)
print(str(sum))
"""),
    ("closure_capture", """
fn make_adder(k: Int) -> (Int) -> Int {
  |x| => x + k
}
let add10 = make_adder(10)
print(str(add10(32)))
"""),
    ("sandbox_denial_result", """
import "std/fs"
match read_file("nonexistent_secret.txt") {
  Ok(_) => print("BAD")
  Err(msg) => print(if contains(msg, "Permission denied") { "DENIED" } else { msg })
}
"""),
    ("div_zero_runtime_error", "print(str(10 / 0))"),
    ("static_contract_violation", """
fn pos(n: Int) -> Int
  require n > 0
{ n }
print(str(pos(-1)))
"""),
]


def run_bin(cmd, code):
    with tempfile.NamedTemporaryFile("w", suffix=".fl", delete=False, encoding="utf-8") as f:
        f.write(code)
        path = f.name
    try:
        r = subprocess.run(cmd + [path], capture_output=True, text=True, timeout=15)
        return r.returncode, r.stdout.replace("\r\n", "\n"), r.stderr.replace("\r\n", "\n")
    finally:
        os.unlink(path)


def main():
    if not os.path.exists(FLOW_RS):
        print(f"Missing release binary: {FLOW_RS}", file=sys.stderr)
        return 1
    passed = 0
    failed = 0
    for name, code in CASES:
        rc_rs, out_rs, err_rs = run_bin([FLOW_RS, "run"], code)
        rc_py, out_py, err_py = run_bin([sys.executable, "-m", "flow", "run"], code)
        ok = (rc_rs == rc_py) and (out_rs == out_py)
        if rc_rs != 0:
            # Verify matching error codes on error cases
            for tag in ("[R001]", "[C001]", "[C002]", "[T002]"):
                if tag in err_py and tag not in err_rs:
                    ok = False
        if ok:
            passed += 1
            print(f"  MATCH  {name}")
        else:
            failed += 1
            print(f"  DIFF   {name}")
            print(f"    RS rc={rc_rs} out={out_rs!r} err={err_rs.strip()!r}")
            print(f"    PY rc={rc_py} out={out_py!r} err={err_py.strip()!r}")
    print(f"Differential parity: {passed}/{passed + failed} matched")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Integration tests for the PyO3 `flow_lang` Python package."""

import pathlib
import tomllib

import flow_lang


def test_version():
    pyproject = tomllib.loads((pathlib.Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
    assert flow_lang.version() == pyproject["project"]["version"]


def test_check_and_replacement_patch():
    bad = flow_lang.check("let u = Unit\n")
    assert bad["ok"] is False
    assert bad["error"]["code"] == "T007"
    assert bad["error"]["replacement"] == "()"

    good = flow_lang.check(
        """
fn clamp_pos(v: Int) -> Int
  ensure result >= 0
{
  if v < 0 { 0 } else { v }
}
clamp_pos(5)
"""
    )
    assert good["ok"] is True
    assert any(p["status"] == "proven" for p in good["contract_proofs"])


def test_run_host_fn_and_bool_int_safety():
    code = """
extern fn get_count() -> Result<Int, String>
match get_count() {
  Ok(n) => "int:" + str(n)
  Err(e) => "err:" + e
}
"""
    ok = flow_lang.run(code, host_fns={"get_count": lambda: 42})
    assert ok["ok"] is True and ok["value"] == "int:42", ok

    # Python bool is a subclass of int — Flow MUST reject True for Int!
    bad = flow_lang.run(code, host_fns={"get_count": lambda: True})
    assert bad["ok"] is True and bad["value"].startswith("err:Host function 'get_count' return error: Expected int (not bool)"), bad


def test_run_sandbox_denial_and_fuel_limit():
    fs_code = """
import "std/fs"
match read_file("secret.txt") {
  Ok(s) => s
  Err(e) => e
}
"""
    r = flow_lang.run(fs_code)
    assert r["ok"] is True and "Permission denied: fs.read" in r["value"], r

    spin = flow_lang.run("fn f(n: Int) -> Int { f(n + 1) }\nf(0)", max_steps=200)
    assert spin["ok"] is False and spin["error"]["code"] == "R007", spin


def test_mock_clock_and_list_return():
    code = """
import "std/time"
extern fn nums() -> Result<List<Int>, String>
let ts = format_iso8601(unix_time_ms())
let xs = match nums() {
  Ok(v) => v
  Err(_) => []
}
print(ts)
xs
"""
    r = flow_lang.run(code, host_fns={"nums": lambda: [1, 2, 3]}, mock_clock_ms=0)
    assert r["ok"] is True, r
    assert r["stdout"].strip() == "1970-01-01T00:00:00.000Z", r
    assert r["value"] == [1, 2, 3], r

    bad_list = flow_lang.run(code, host_fns={"nums": lambda: [1, True, 3]}, mock_clock_ms=0)
    assert bad_list["ok"] is True and bad_list["value"] == [], bad_list


def test_inspect():
    info = flow_lang.inspect('import "std/map"\nfn add(a: Int, b: Int) -> Int { a + b }\n')
    assert info["ok"] is True
    assert "std/map" in info["std_modules"]
    assert info["functions"][0]["name"] == "add"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"PASS: {name}")
    print("ALL FLOW-PY TESTS PASSED!")

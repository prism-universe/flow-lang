"""Tests for Flow v0.5 superpowers: std/* modules, extern fn FFI, deny-by-default sandbox, and inspect."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from flow.capabilities import CapabilityPolicy
from flow.cli import check_source_manifest, inspect_source, run_source
from flow.errors import FlowError
from flow.eval import RecordValue, make_result_value


class FlowV05SuperpowerTests(unittest.TestCase):
    def assert_same_result(
        self,
        src: str,
        policy: CapabilityPolicy | None = None,
        host_fns: dict[str, object] | None = None,
    ) -> object:
        v_eval = run_source(src, filename="v05.fl", engine="eval", policy=policy, host_fns=host_fns)  # type: ignore[arg-type]
        v_vm = run_source(src, filename="v05.fl", engine="vm", policy=policy, host_fns=host_fns)  # type: ignore[arg-type]
        self.assertEqual(v_vm, v_eval)
        return v_vm

    def test_std_modules_required_for_namespaced_builtins(self) -> None:
        with self.assertRaises(FlowError) as ctx:
            run_source("abs_int(-5)", check_only=True)
        self.assertEqual(ctx.exception.code, "T007")
        self.assertIn('import "std/math"', ctx.exception.hint or "")

    def test_std_math_list_str_regex_hash_csv_time(self) -> None:
        src = """
        import "std/math"
        import "std/list"
        import "std/str"
        import "std/regex"
        import "std/hash"
        import "std/csv"
        import "std/time"

        let m = abs_int(-7) + min_int(3, 9) + max_int(2, 5) + floor(2.9) + ceil(2.1) + round(2.6)
        let s_ok = match sqrt(9.0) {
          Ok(v) => v
          Err(_) => -1.0
        }
        let nums = [3, 1, 2, 2, 5] |> unique_int() |> sort_int() |> reverse() |> take(3)
        let has_big = nums |> any(|n| => n >= 5)
        let all_pos = nums |> all(|n| => n > 0)
        let up = "hello world" |> replace("world", "flow") |> to_upper()
        let digits = regex_find_all("[0-9]+", "id=12, count=34")
        let h_ok = len_str(sha256("flow")) == 64
        let rows = match csv_parse("a,b\\n1,2") {
          Ok(r) => len(r)
          Err(_) => -1
        }
        let ts_ok = unix_time_ms() > 0
        [str(m), str(s_ok), str(nums), str(has_big), str(all_pos), up, str(digits), str(h_ok), str(rows), str(ts_ok)] |> join("|")
        """
        val = self.assert_same_result(src)
        self.assertEqual(
            val,
            "23|3.0|[5, 3, 2]|true|true|HELLO FLOW|[12, 34]|true|2|true",
        )

    def test_unknown_std_module_error(self) -> None:
        with self.assertRaises(FlowError) as ctx:
            run_source('import "std/nope"\n1\n', check_only=True)
        self.assertEqual(ctx.exception.code, "M001")

    def test_extern_host_registry_contracts_and_exception_wrapping(self) -> None:
        src = """
        type Score { label: String, value: Int }
        extern fn analyze(text: String) -> Result<Score, String>
          require len_str(text) > 0
        extern fn boom(x: Int) -> Result<Int, String>
        extern fn get_nums() -> List<Int>

        let s = match analyze("great") {
          Ok(sc) => sc.label + ":" + str(sc.value)
          Err(e) => "ERR:" + e
        }
        let b = match boom(1) {
          Ok(_) => "BAD"
          Err(e) => if contains(e, "kaboom") { "CAUGHT" } else { e }
        }
        let ns = get_nums()
        [s, b, str(ns)] |> join("|")
        """
        def host_analyze(text: str) -> dict[str, object]:
            return {"label": text.upper(), "value": len(text) * 10}

        def host_boom(x: int) -> int:
            raise ValueError("kaboom")

        def host_get_nums() -> list[int]:
            return [1, 2, 3]

        val = self.assert_same_result(
            src,
            host_fns={"analyze": host_analyze, "boom": host_boom, "get_nums": host_get_nums},
        )
        self.assertEqual(val, "GREAT:50|CAUGHT|[1, 2, 3]")

    def test_extern_boundary_rejects_bool_as_int_and_closures(self) -> None:
        # Bool must NEVER slip through Int (bool subclasses int in Python!)
        with self.assertRaises(FlowError) as ctx1:
            run_source(
                "extern fn bad_int() -> Int\nbad_int()",
                engine="vm",
                host_fns={"bad_int": lambda: True},
            )
        self.assertEqual(ctx1.exception.code, "R006")

        # Recursive List<Int> element validation rejects bool inside list
        with self.assertRaises(FlowError) as ctx2:
            run_source(
                "extern fn bad_list() -> List<Int>\nbad_list()",
                engine="vm",
                host_fns={"bad_list": lambda: [1, False, 3]},
            )
        self.assertEqual(ctx2.exception.code, "R006")

        # Closures forbidden across extern fn boundaries
        with self.assertRaises(FlowError) as ctx3:
            run_source("extern fn take_cb(f: (Int) -> Int) -> Int\n1", check_only=True)
        self.assertEqual(ctx3.exception.code, "T019")

    def test_extern_py_binding_and_ffi_capability_flag(self) -> None:
        src = 'extern "py:math.hypot" fn hypot(a: Float, b: Float) -> Float\nhypot(3.0, 4.0)\n'
        manifest = check_source_manifest(src)
        self.assertEqual(manifest["required_capabilities"], ["ffi.call"])
        self.assertEqual(manifest["required_ffi"], ["py:math.hypot"])

        # Allowed with wildcard py:math.*
        pol_ok = CapabilityPolicy(ffi_allowed=True, ffi_targets=("py:math.*",))
        self.assertAlmostEqual(self.assert_same_result(src, policy=pol_ok), 5.0)

        # Denied without ffi permission
        pol_no = CapabilityPolicy.deny_all()
        with self.assertRaises(FlowError) as ctx:
            run_source(src, engine="vm", policy=pol_no)
        self.assertEqual(ctx.exception.code, "R006")

    def test_env_and_http_capability_sandboxing(self) -> None:
        os.environ["FLOW_TEST_KEY"] = "SECRET_OK"
        try:
            src = """
            import "std/env"
            import "std/http"
            let e_ok = match env_get("FLOW_TEST_KEY") {
              Ok(v) => v
              Err(e) => e
            }
            let e_bad = match env_get("OTHER_KEY") {
              Ok(_) => "BREACH"
              Err(e) => if starts_with(e, "Permission denied") { "DENIED" } else { e }
            }
            let h_bad = match http_get("https://blocked.example.com/data") {
              Ok(_) => "BREACH"
              Err(e) => if starts_with(e, "Permission denied") { "DENIED" } else { e }
            }
            let p_bad = match http_post("https://blocked.example.com/hook", "{}", "application/json") {
              Ok(_) => "BREACH"
              Err(e) => if starts_with(e, "Permission denied") { "DENIED" } else { e }
            }
            [e_ok, e_bad, h_bad, p_bad]
            """
            pol = CapabilityPolicy(
                env_allowed=True,
                env_keys=("FLOW_TEST_KEY",),
                net_allowed=True,
                net_hosts=("allowed.example.com",),
            )
            self.assertEqual(self.assert_same_result(src, policy=pol), ["SECRET_OK", "DENIED", "DENIED", "DENIED"])
        finally:
            os.environ.pop("FLOW_TEST_KEY", None)

    def test_cli_deny_by_default_and_inspect_json(self) -> None:
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "app.fl"
            script.write_text(
                'import "std/math"\n'
                'import "std/http"\n'
                'type Req { url: String }\n'
                'extern "py:math.hypot" fn hypot(a: Float, b: Float) -> Float\n'
                'fn fetch(r: Req) -> Result<String, String>\n'
                '  require len_str(r.url) > 0\n'
                '{\n'
                '  http_get(r.url)\n'
                '}\n'
                'print(match fetch(Req { url: "https://example.com" }) {\n'
                '  Ok(s) => s\n'
                '  Err(e) => if starts_with(e, "Permission denied") { "DEFAULT_DENIED" } else { e }\n'
                '})\n',
                encoding="utf-8",
            )
            # Zero flags => deny-by-default blocks http_get!
            p_run = subprocess.run(
                [sys.executable, "-m", "flow", "run", str(script)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_run.returncode, 0, p_run.stderr)
            self.assertEqual(p_run.stdout.strip(), "DEFAULT_DENIED")

            # flow inspect --json emits full schema & capability manifest
            p_ins = subprocess.run(
                [sys.executable, "-m", "flow", "inspect", "--json", str(script)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ins.returncode, 0, p_ins.stderr)
            info = json.loads(p_ins.stdout)
            self.assertTrue(info["ok"])
            self.assertEqual(info["std_modules"], ["std/http", "std/math"])
            self.assertEqual(info["required_capabilities"], ["net.http"])
            self.assertEqual(info["types"][0]["name"], "Req")
            self.assertEqual(info["functions"][0]["contracts"], ["require"])
            self.assertEqual(info["externs"][0]["binding"], "py:math.hypot")


if __name__ == "__main__":
    unittest.main()

"""Tests for Phase 3 (modules, stdlib) and VM safety fixes (stack_base, reentry_depth)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from flow.cli import run_source
from flow.errors import FlowError
from flow.eval import ResultValue


class FlowPhase3Tests(unittest.TestCase):
    def assert_same_result(self, src: str, filename: str = "p3.fl") -> object:
        v_eval = run_source(src, filename=filename, engine="eval")
        v_vm = run_source(src, filename=filename, engine="vm")
        self.assertEqual(v_vm, v_eval)
        return v_vm

    def test_try_unwrap_cleans_partial_stack_with_ensure(self) -> None:
        src = """
        fn add3(a: Int, b: Int, c: Int) -> Int { a + b + c }
        fn bad() -> Result<Int, String> { Err("nope") }
        fn inner() -> Result<Int, String>
          ensure match result {
            Ok(v) => v > 0
            Err(e) => e == "nope"
          }
        {
          // 'add3' and '10' are already on the stack when bad()? unwinds
          Ok(add3(10, bad()?, 30))
        }
        fn outer() -> Int {
          let r = match inner() {
            Ok(v) => v
            Err(_) => 77
          }
          100 + r
        }
        outer()
        """
        val = self.assert_same_result(src)
        self.assertEqual(val, 177)

    def test_reentrant_map_recursion_triggers_r005_not_python_recursion_error(self) -> None:
        src = """
        fn deep(n: Int) -> Int {
          let xs = [n + 1] |> map(|k| => deep(k))
          xs[0]
        }
        deep(0)
        """
        with self.assertRaises(FlowError) as ctx:
            run_source(src, filename="reentry.fl", engine="vm")
        self.assertEqual(ctx.exception.kind, "RuntimeError")
        self.assertEqual(ctx.exception.code, "R005")

    def test_module_imports_and_diamond_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "base.fl").write_text(
                "type Point { x: Int, y: Int }\nfn sum_pt(p: Point) -> Int { p.x + p.y }\n",
                encoding="utf-8",
            )
            (root / "left.fl").write_text(
                'import "base.fl"\nfn left_val(p: Point) -> Int { sum_pt(p) + 1 }\n',
                encoding="utf-8",
            )
            (root / "right.fl").write_text(
                'import "base.fl"\nfn right_val(p: Point) -> Int { sum_pt(p) + 2 }\n',
                encoding="utf-8",
            )
            entry = root / "main.fl"
            entry_src = (
                'import "left.fl"\n'
                'import "right.fl"\n'
                'let p = Point { x: 10, y: 20 }\n'
                'left_val(p) + right_val(p)\n'
            )
            entry.write_text(entry_src, encoding="utf-8")
            val = self.assert_same_result(entry_src, filename=str(entry))
            self.assertEqual(val, 63)

    def test_missing_and_circular_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_entry = root / "m.fl"
            with self.assertRaises(FlowError) as ctx1:
                run_source('import "nope.fl"\n1\n', filename=str(missing_entry))
            self.assertEqual(ctx1.exception.code, "M001")

            a = root / "a.fl"
            b = root / "b.fl"
            a.write_text('import "b.fl"\n', encoding="utf-8")
            b.write_text('import "a.fl"\n', encoding="utf-8")
            with self.assertRaises(FlowError) as ctx2:
                run_source(a.read_text(encoding="utf-8"), filename=str(a))
            self.assertEqual(ctx2.exception.code, "M002")

    def test_file_string_and_json_stdlib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_path = (Path(tmp) / "cfg.json").as_posix()
            src = f"""
            let raw = "{{\\"name\\": \\"flow\\", \\"ver\\": 3, \\"fast\\": true, \\"ratio\\": 2.5}}"
            fn run_cfg() -> Result<String, String> {{
              let _ = write_file("{data_path}", raw)?
              let text = read_file("{data_path}")?
              let name = json_get_str(text, "name")?
              let ver = json_get_int(text, "ver")?
              let fast = json_get_bool(text, "fast")?
              let ratio = json_get_float(text, "ratio")?
              let parsed_n = ("  42  " |> trim() |> to_int())?
              let joined = "a, b, c" |> split(",") |> map(|s| => trim(s)) |> join("-")
              assert(json_valid(text), "valid json")
              assert(starts_with(joined, "a-"), "starts_with")
              assert(contains(joined, "-b-"), "contains")
              Ok(name + ":" + str(ver) + ":" + str(fast) + ":" + str(ratio) + ":" + str(parsed_n) + ":" + joined)
            }}
            run_cfg()
            """
            res = self.assert_same_result(src)
            self.assertEqual(res, ResultValue(True, "flow:3:true:2.5:42:a-b-c"))

    def test_json_strict_bool_vs_int_and_missing_file(self) -> None:
        src = """
        let bad_int = json_get_int("{\\"flag\\": true}", "flag")
        let bad_float = json_get_float("{\\"flag\\": true}", "flag")
        let bad_parse = to_int("abc")
        let bad_file = read_file("this_file_does_not_exist_12345.txt")
        let flags = [
          match bad_int {
            Ok(_) => false
            Err(_) => true
          },
          match bad_float {
            Ok(_) => false
            Err(_) => true
          },
          match bad_parse {
            Ok(_) => false
            Err(_) => true
          },
          match bad_file {
            Ok(_) => false
            Err(_) => true
          }
        ]
        flags
        """
        val = self.assert_same_result(src)
        self.assertEqual(val, [True, True, True, True])


if __name__ == "__main__":
    unittest.main()

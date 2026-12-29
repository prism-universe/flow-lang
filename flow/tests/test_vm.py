"""Differential tests comparing Flow's Bytecode VM against the reference Evaluator."""

from __future__ import annotations

import io
import subprocess
import sys
import unittest
from pathlib import Path

from flow.cli import disassemble_source, run_source
from flow.errors import FlowError


class FlowVMDifferentialTests(unittest.TestCase):
    def assert_same_result(self, src: str) -> tuple[object, str]:
        out_eval = io.StringIO()
        out_vm = io.StringIO()
        val_eval = run_source(src, filename="diff.fl", stdout=out_eval, engine="eval")
        val_vm = run_source(src, filename="diff.fl", stdout=out_vm, engine="vm")
        self.assertEqual(val_vm, val_eval)
        self.assertEqual(out_vm.getvalue(), out_eval.getvalue())
        return val_vm, out_vm.getvalue().strip()

    def assert_same_error(self, src: str, expected_code: str) -> None:
        with self.assertRaises(FlowError) as ctx_eval:
            run_source(src, filename="err.fl", engine="eval")
        with self.assertRaises(FlowError) as ctx_vm:
            run_source(src, filename="err.fl", engine="vm")
        self.assertEqual(ctx_eval.exception.code, expected_code)
        self.assertEqual(ctx_vm.exception.code, expected_code)
        self.assertEqual(ctx_vm.exception.kind, ctx_eval.exception.kind)

    def test_diff_nested_upvalue_closures(self) -> None:
        src = """
        let g = 100
        fn make_adder(a: Int) -> (Int) -> (Int) -> Int {
          |b| => |c| => g + a + b + c
        }
        let add10 = make_adder(10)
        let add15 = add10(5)
        add15(2)
        """
        val, _ = self.assert_same_result(src)
        self.assertEqual(val, 117)

    def test_diff_top_level_and_block_shadowing(self) -> None:
        src = """
        let x = 10
        fn get_x() -> Int { x }
        let x = 20
        let block_res = {
          let y = 1
          let f = || => y
          let y = 99
          f() + y
        }
        [get_x(), x, block_res]
        """
        val, _ = self.assert_same_result(src)
        self.assertEqual(val, [10, 20, 100])

    def test_diff_mutual_recursion_and_forward_call(self) -> None:
        src = """
        let answer = is_even(10)
        fn is_even(n: Int) -> Bool {
          if n == 0 { true } else { is_odd(n - 1) }
        }
        fn is_odd(n: Int) -> Bool {
          if n == 0 { false } else { is_even(n - 1) }
        }
        [answer, is_odd(7), is_even(7)]
        """
        val, _ = self.assert_same_result(src)
        self.assertEqual(val, [True, True, False])

    def test_diff_try_unwrap_triggers_ensure_on_err_exit(self) -> None:
        src = """
        fn fail() -> Result<Int, String> { Err("boom") }
        fn guarded() -> Result<Int, String>
          ensure match result {
            Ok(_) => true
            Err(_) => false
          }
        {
          let v = fail()?
          Ok(v + 1)
        }
        guarded()
        """
        self.assert_same_error(src, "C002")

    def test_diff_short_circuit_boolean_ops(self) -> None:
        src = """
        let a = false && (1 / 0 == 0)
        let b = true || (1 / 0 == 0)
        [a, b]
        """
        val, _ = self.assert_same_result(src)
        self.assertEqual(val, [False, True])

    def test_diff_records_results_match_and_pipelines(self) -> None:
        src = """
        type Order { id: Int, amount: Float, coupon: Float }
        fn discount(p: Float, c: Float) -> Float
          require p >= 0.0 && c >= 0.0 && c <= 1.0
          ensure result >= 0.0
        {
          p * (1.0 - c)
        }
        fn process(o: Order) -> Result<Float, String> {
          if o.amount <= 0.0 {
            Err("invalid")
          } else {
            Ok(discount(o.amount, o.coupon))
          }
        }
        let orders = [
          Order { id: 1, amount: 100.0, coupon: 0.2 },
          Order { id: 2, amount: -5.0, coupon: 0.0 },
          Order { id: 3, amount: 200.0, coupon: 0.1 }
        ]
        let factor = 2.0
        orders
          |> map(|o| => match process(o) {
            Ok(v) => v * factor
            Err(_) => 0.0
          })
          |> reduce(0.0, |acc, v| => acc + v)
        """
        val, _ = self.assert_same_result(src)
        self.assertAlmostEqual(val, 520.0)

    def test_diff_runtime_errors_match(self) -> None:
        self.assert_same_error("[1, 2][5]", "R002")
        self.assert_same_error("let z = 0\n10 / z", "R001")
        self.assert_same_error("let z = 0\n10 % z", "R001")
        self.assert_same_error(
            """
            fn non_neg(x: Int) -> Int require x >= 0 { x }
            [1, -3] |> map(|n| => non_neg(n))
            """,
            "C001",
        )

    def test_vm_stack_overflow_clean_error(self) -> None:
        src = """
        fn spin(n: Int) -> Int { spin(n + 1) }
        spin(0)
        """
        with self.assertRaises(FlowError) as ctx:
            run_source(src, filename="spin.fl", engine="vm")
        self.assertEqual(ctx.exception.code, "R005")

    def test_cli_disassembler_and_both_engines_on_demo(self) -> None:
        root = Path(__file__).resolve().parents[2]
        demo = root / "flow" / "examples" / "demo.fl"
        demo_src = demo.read_text(encoding="utf-8")

        dis = disassemble_source(demo_src, str(demo))
        self.assertIn("CHECK_REQUIRE", dis)
        self.assertIn("CHECK_ENSURE", dis)
        self.assertIn("TRY_UNWRAP", dis)
        self.assertIn("BUILD_RECORD", dis)

        p_vm = subprocess.run(
            [sys.executable, "-m", "flow", "run", "--engine", "vm", str(demo)],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
        p_ev = subprocess.run(
            [sys.executable, "-m", "flow", "run", "--engine", "eval", str(demo)],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_vm.returncode, 0, p_vm.stderr)
        self.assertEqual(p_ev.returncode, 0, p_ev.stderr)
        self.assertEqual(p_vm.stdout, p_ev.stdout)


if __name__ == "__main__":
    unittest.main()

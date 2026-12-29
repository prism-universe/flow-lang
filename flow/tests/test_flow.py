"""Tests for Flow v0.1 lexer, parser, type checker, evaluator, and CLI."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from flow.cli import run_source
from flow.errors import FlowError


class FlowLanguageTests(unittest.TestCase):
    def eval_with_output(self, src: str) -> tuple[object, str]:
        buf = io.StringIO()
        val = run_source(src, filename="test.fl", stdout=buf)
        return val, buf.getvalue().strip()

    def test_pipeline_and_contracts_demo(self) -> None:
        src = """
        fn discount(price: Float, pct: Float) -> Float
          require price >= 0.0
          require pct >= 0.0 && pct <= 1.0
          ensure result >= 0.0
        {
          price * (1.0 - pct)
        }

        [100.0, 250.0, 40.0]
          |> filter(|p| => p > 50.0)
          |> map(|p| => discount(p, 0.2))
          |> reduce(0.0, |acc, p| => acc + p)
        """
        val, _ = self.eval_with_output(src)
        self.assertAlmostEqual(val, 280.0)

    def test_recursion_and_if_expression(self) -> None:
        src = """
        fn fib(n: Int) -> Int
          require n >= 0
          ensure result >= 0
        {
          if n <= 1 {
            n
          } else {
            fib(n - 1) + fib(n - 2)
          }
        }
        fib(8)
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, 21)

    def test_zero_arg_lambda_and_higher_order_fn(self) -> None:
        src = """
        fn run_twice(f: () -> Int) -> Int {
          f() + f()
        }
        let make = || => 21
        run_twice(make)
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, 42)

    def test_newline_prevents_accidental_call_or_subtraction(self) -> None:
        src = """
        fn id(x: Int) -> Int { x }
        let res = {
          id(10)
          (5)
        }
        let a = 10
        let b = {
          a
          -3
        }
        res + b
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, 2)

    def test_immutable_list_builtins(self) -> None:
        src = """
        let base = [1, 2]
        let extended = base |> push(3) |> concat([4, 5])
        assert(len(base) == 2, "base remains immutable")
        assert(extended[4] == 5, "index access works")
        len(extended)
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, 5)

    def test_chained_comparison_rejected(self) -> None:
        src = "let ok = 1 < 2 < 3"
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.code, "P004")

    def test_same_line_statements_rejected(self) -> None:
        src = "let a = 1 let b = 2"
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.code, "P001")

    def test_strict_no_implicit_int_float_coercion(self) -> None:
        src = "let x = 1 + 2.0"
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.code, "T002")

    def test_contract_must_be_bool(self) -> None:
        src = """
        fn bad(x: Int) -> Int
          require x + 1
        {
          x
        }
        """
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.code, "T005")

    def test_require_violation_reports_contract_error(self) -> None:
        src = """
        fn safe_div(a: Int, b: Int) -> Int
          require b != 0
        {
          a / b
        }
        safe_div(10, 0)
        """
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.kind, "ContractViolation")
        self.assertEqual(ctx.exception.code, "C001")

    def test_ensure_violation_reports_contract_error(self) -> None:
        src = """
        fn always_pos(x: Int) -> Int
          ensure result > 0
        {
          x - 10
        }
        always_pos(5)
        """
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.kind, "ContractViolation")
        self.assertEqual(ctx.exception.code, "C002")

    def test_cli_demo_and_json_error(self) -> None:
        root = Path(__file__).resolve().parents[2]
        demo = root / "flow" / "examples" / "demo.fl"
        proc = subprocess.run(
            [sys.executable, "-m", "flow", "run", str(demo)],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Total: 424.0", proc.stdout)
        self.assertIn("5! = 120", proc.stdout)

        bad_proc = subprocess.run(
            [sys.executable, "-m", "flow", "check", "--json", str(root / "flow" / "examples" / "missing.fl")],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_proc.returncode, 0)
        payload = json.loads(bad_proc.stderr)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "I001")

    def test_records_and_field_access(self) -> None:
        src = """
        type User {
          name: String
          age: Int
        }
        fn is_adult(u: User) -> Bool {
          u.age >= 18
        }
        let users = [
          User { name: "Ada", age: 30 },
          User { name: "Sam", age: 15 }
        ]
        users |> filter(|u| => is_adult(u)) |> len()
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, 1)

    def test_result_try_propagation_and_match(self) -> None:
        src = """
        fn safe_div(a: Int, b: Int) -> Result<Int, String> {
          if b == 0 {
            Err("division by zero")
          } else {
            Ok(a / b)
          }
        }
        fn double_div(a: Int, b: Int) -> Result<Int, String> {
          let q = safe_div(a, b)?
          Ok(q * 2)
        }
        let r1 = match double_div(10, 2) {
          Ok(v) => v
          Err(_) => -1
        }
        let r2 = match double_div(10, 0) {
          Ok(v) => v
          Err(_) => -1
        }
        [r1, r2]
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, [10, -1])

    def test_non_exhaustive_match_rejected(self) -> None:
        src = """
        let r: Result<Int, String> = Ok(1)
        match r {
          Ok(v) => v
        }
        """
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.code, "T014")

    def test_static_contract_violation_caught_at_check_time(self) -> None:
        src = """
        fn safe_div(a: Int, b: Int) -> Int
          require b != 0
        {
          a / b
        }
        let zero = 0
        safe_div(10, zero)
        """
        with self.assertRaises(FlowError) as ctx:
            run_source(src, filename="static_test.fl", check_only=True)
        self.assertEqual(ctx.exception.kind, "ContractViolation")
        self.assertEqual(ctx.exception.code, "C001")

    def test_static_ensure_violation_caught_at_check_time(self) -> None:
        src = """
        fn always_bad() -> Int
          ensure result > 0
        {
          -5
        }
        """
        with self.assertRaises(FlowError) as ctx:
            run_source(src, filename="static_ensure.fl", check_only=True)
        self.assertEqual(ctx.exception.kind, "ContractViolation")
        self.assertEqual(ctx.exception.code, "C002")

    def test_dynamic_runtime_contract_violation(self) -> None:
        src = """
        fn non_neg(x: Int) -> Int
          require x >= 0
        {
          x
        }
        [5, -2] |> map(|n| => non_neg(n))
        """
        # Passes static check since list elements aren't traced into map, caught at runtime
        run_source(src, filename="dyn.fl", check_only=True)
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.kind, "ContractViolation")
        self.assertEqual(ctx.exception.code, "C001")

    def test_empty_if_block_with_uppercase_ident_not_record_lit(self) -> None:
        src = """
        type Box { val: Int }
        let Flag = true
        if Flag {}
        let b = Box { val: 7 }
        if (b == Box { val: 7 }) {
          b.val
        } else {
          0
        }
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, 7)

    def test_lambda_in_pipeline_and_direct_call(self) -> None:
        src = """
        fn apply_twice(f: (Int) -> Int, x: Int) -> Int {
          f(f(x))
        }
        fn double(n: Int) -> Int { n * 2 }
        fn add_offset(n: Int, offset: Int) -> Int { n + offset }

        let result_val = 5
          |> (|x| => apply_twice(double, x))
          |> add_offset(10)
          |> (|x| => {
            let bonus = 3
            x + bonus
          })
        let direct = (|x| => x + 1)(5)
        result_val + direct
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, 39)

    def test_unit_literal_records_try_and_match_workflow(self) -> None:
        src = """
        type User { username: String, age: Int, balance: Float }
        type Item { name: String, price: Float, min_age: Int }

        fn check_age(u: User, item: Item) -> Result<Unit, String> {
          if u.age < item.min_age {
            Err(u.username + " is too young for " + item.name)
          } else {
            Ok(())
          }
        }

        fn charge_user(u: User, amount: Float) -> Result<Float, String>
          require amount >= 0.0
        {
          if u.balance < amount {
            Err("Insufficient funds for " + u.username)
          } else {
            Ok(u.balance - amount)
          }
        }

        fn buy_item(u: User, item: Item) -> Result<String, String> {
          let _ = check_age(u, item)?
          let remaining = charge_user(u, item.price)?
          Ok(u.username + " bought " + item.name + ". Remaining: " + str(remaining))
        }

        let alice = User { username: "Alice", age: 22, balance: 50.0 }
        let game = Item { name: "CyberQuest", price: 39.99, min_age: 18 }
        match buy_item(alice, game) {
          Ok(receipt) => receipt
          Err(reason) => "Purchase rejected: " + reason
        }
        """
        val, _ = self.eval_with_output(src)
        self.assertTrue(str(val).startswith("Alice bought CyberQuest. Remaining: 10.0"))

    def test_lexical_shadowing_preserves_closure_binding(self) -> None:
        src = """
        let x = 10
        let f = || => x
        let x = 20
        f()
        """
        val, _ = self.eval_with_output(src)
        self.assertEqual(val, 10)

    def test_forward_and_recursive_record_types_and_cycle_rejection(self) -> None:
        ok_src = """
        type Outer { inner: Inner }
        type Inner { x: Int }
        type Node { val: Int, next: List<Node> }
        let o = Outer { inner: Inner { x: 42 } }
        let n = Node { val: o.inner.x, next: [] }
        n.val
        """
        val, _ = self.eval_with_output(ok_src)
        self.assertEqual(val, 42)

        bad_src = """
        type Loop { self_ref: Loop }
        1
        """
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(bad_src)
        self.assertEqual(ctx.exception.code, "T017")

    def test_try_disallowed_in_contracts(self) -> None:
        src = """
        fn helper() -> Result<Int, String> { Ok(1) }
        fn bad() -> Result<Int, String>
          require helper()? > 0
        {
          Ok(1)
        }
        """
        with self.assertRaises(FlowError) as ctx:
            self.eval_with_output(src)
        self.assertEqual(ctx.exception.code, "T013")

    def test_runtime_oob_and_div_zero(self) -> None:
        with self.assertRaises(FlowError) as ctx1:
            self.eval_with_output("[10, 20][-1]")
        self.assertEqual(ctx1.exception.code, "R002")

        with self.assertRaises(FlowError) as ctx2:
            self.eval_with_output("let a = 1.0\nlet b = 0.0\na / b")
        self.assertEqual(ctx2.exception.code, "R001")


if __name__ == "__main__":
    unittest.main()

"""Tests for Flow v0.4: generic user-defined enums (ADTs), uniform bytecode, and capability sandboxing."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from flow.capabilities import CapabilityPolicy
from flow.cli import check_source_manifest, disassemble_source, run_source
from flow.errors import FlowError
from flow.eval import VariantValue


class FlowV04Tests(unittest.TestCase):
    def assert_same_result(self, src: str, policy: CapabilityPolicy | None = None) -> object:
        v_eval = run_source(src, filename="v04.fl", engine="eval", policy=policy)
        v_vm = run_source(src, filename="v04.fl", engine="vm", policy=policy)
        self.assertEqual(v_vm, v_eval)
        return v_vm

    def test_generic_option_enum_and_inference(self) -> None:
        src = """
        enum Option<T> {
          Some(T)
          None
        }
        fn find_pos(xs: List<Int>, idx: Int) -> Option<Int> {
          if idx < 0 || idx >= len(xs) {
            None
          } else {
            Some(xs[idx])
          }
        }
        fn unwrap_or(opt: Option<Int>, fallback: Int) -> Int {
          match opt {
            Some(v) => v
            None => fallback
          }
        }
        let a = unwrap_or(find_pos([10, 20, 30], 1), -1)
        let b = unwrap_or(find_pos([10, 20, 30], 9), -1)
        let c: Option<String> = None
        let s = match c {
          Some(t) => t
          None => "empty"
        }
        [str(a), str(b), s] |> join(",")
        """
        val = self.assert_same_result(src)
        self.assertEqual(val, "20,-1,empty")

    def test_recursive_json_value_enum(self) -> None:
        src = """
        enum JsonValue {
          JNull
          JBool(Bool)
          JNum(Float)
          JStr(String)
          JArr(List<JsonValue>)
        }
        fn json_size(v: JsonValue) -> Int {
          match v {
            JNull => 1
            JBool(_) => 1
            JNum(_) => 1
            JStr(_) => 1
            JArr(items) => 1 + (items |> map(json_size) |> reduce(0, |acc, n| => acc + n))
          }
        }
        let doc = JArr([JNull, JBool(true), JNum(3.14), JStr("hi"), JArr([JNum(1.0)])])
        json_size(doc)
        """
        val = self.assert_same_result(src)
        self.assertEqual(val, 7)

    def test_nested_variant_pattern_matching(self) -> None:
        src = """
        enum Option<T> {
          Some(T)
          None
        }
        fn extract(x: Option<Result<Int, String>>) -> Int {
          match x {
            Some(Ok(v)) => v
            Some(Err(_)) => -1
            None => 0
          }
        }
        let r1: Option<Result<Int, String>> = Some(Ok(42))
        let r2: Option<Result<Int, String>> = Some(Err("bad"))
        let r3: Option<Result<Int, String>> = None
        [extract(r1), extract(r2), extract(r3)]
        """
        val = self.assert_same_result(src)
        self.assertEqual(val, [42, -1, 0])

    def test_non_exhaustive_enum_lists_missing_variants(self) -> None:
        src = """
        enum Option<T> {
          Some(T)
          None
        }
        let x: Option<Int> = Some(1)
        match x {
          Some(v) => v
        }
        """
        with self.assertRaises(FlowError) as ctx:
            run_source(src, filename="ex.fl", check_only=True)
        self.assertEqual(ctx.exception.code, "T014")
        self.assertIn("missing variants: None", ctx.exception.message)

    def test_uniform_adt_bytecode_opcodes(self) -> None:
        src = """
        enum Option<T> {
          Some(T)
          None
        }
        let r: Result<Int, String> = Ok(5)
        let o: Option<Int> = Some(10)
        let a = match r {
          Ok(v) => v
          Err(_) => 0
        }
        let b = match o {
          Some(v) => v
          None => 0
        }
        a + b
        """
        dis = disassemble_source(src)
        self.assertIn("MAKE_VARIANT", dis)
        self.assertIn("CHECK_TAG", dis)
        self.assertIn("UNWRAP_PAYLOAD", dis)
        self.assertNotIn("IS_OK", dis)
        self.assertNotIn("IS_ERR", dis)
        self.assertNotIn("UNWRAP_RESULT", dis)

    def test_capability_sandbox_denial_and_traversal_defense(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "data"
            allowed_evil = root / "data_evil"
            allowed.mkdir()
            allowed_evil.mkdir()
            secret = root / "secret.txt"
            secret.write_text("TOP_SECRET", encoding="utf-8")
            evil = allowed_evil / "evil.txt"
            evil.write_text("EVIL", encoding="utf-8")
            good = allowed / "ok.txt"
            good.write_text("HELLO", encoding="utf-8")

            policy = CapabilityPolicy(
                read_allowed=True,
                write_allowed=False,
                read_dirs=(str(allowed),),
            )
            traversal = (allowed / ".." / "secret.txt").as_posix()
            good_p = good.as_posix()
            evil_p = evil.as_posix()
            out_p = (allowed / "new.txt").as_posix()

            src = f"""
            let r_ok = read_file("{good_p}")
            let r_trav = read_file("{traversal}")
            let r_prefix = read_file("{evil_p}")
            let r_write = write_file("{out_p}", "nope")
            [
              match r_ok {{
                Ok(s) => s
                Err(e) => "ERR:" + e
              }},
              match r_trav {{
                Ok(_) => "BREACH"
                Err(e) => if starts_with(e, "Permission denied") {{ "DENIED" }} else {{ e }}
              }},
              match r_prefix {{
                Ok(_) => "BREACH"
                Err(e) => if starts_with(e, "Permission denied") {{ "DENIED" }} else {{ e }}
              }},
              match r_write {{
                Ok(_) => "BREACH"
                Err(e) => if starts_with(e, "Permission denied") {{ "DENIED" }} else {{ e }}
              }}
            ]
            """
            val = self.assert_same_result(src, policy=policy)
            self.assertEqual(val, ["HELLO", "DENIED", "DENIED", "DENIED"])
            self.assertFalse((allowed / "new.txt").exists())

    def test_static_capability_manifest_and_cli_no_fs(self) -> None:
        pure_manifest = check_source_manifest("let x = 1 + 2\nx")
        self.assertEqual(pure_manifest, {"ok": True, "required_capabilities": []})

        fs_src = """
        fn copy(src: String, dst: String) -> Result<Unit, String> {
          let content = read_file(src)?
          write_file(dst, content)
        }
        copy("a.txt", "b.txt")
        """
        fs_manifest = check_source_manifest(fs_src)
        self.assertEqual(fs_manifest, {"ok": True, "required_capabilities": ["fs.read", "fs.write"]})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(__file__).resolve().parents[2]
            script = Path(tmp) / "fs_test.fl"
            script.write_text(
                'let r = read_file("x.txt")\n'
                'print(match r {\n'
                '  Ok(s) => s\n'
                '  Err(e) => if starts_with(e, "Permission denied") { "SAFE_DENY" } else { e }\n'
                '})\n',
                encoding="utf-8",
            )
            p_check = subprocess.run(
                [sys.executable, "-m", "flow", "check", "--json", str(script)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_check.returncode, 0, p_check.stderr)
            self.assertEqual(
                json.loads(p_check.stdout),
                {"ok": True, "required_capabilities": ["fs.read"]},
            )

            p_run = subprocess.run(
                [sys.executable, "-m", "flow", "run", "--no-fs", str(script)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_run.returncode, 0, p_run.stderr)
            self.assertEqual(p_run.stdout.strip(), "SAFE_DENY")


if __name__ == "__main__":
    unittest.main()

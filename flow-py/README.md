# `prism-flow-lang` — Sandboxed Flow Runtime for Python

Run **contract-verified, deny-by-default sandboxed** Flow scripts directly inside Python at **native Rust speed** (PyO3).

## Install

```sh
pip install prism-flow-lang
```

*(Import name in Python stays `import flow_lang`.)*

## Quick Start

```python
import flow_lang

code = """
extern fn score_text(text: String) -> Result<Int, String>
  require len_str(text) > 0

let s = score_text("hello Flow")?
s * 2
"""

def score_text(text: str) -> int:
    return len(text) * 10

res = flow_lang.run(code, host_fns={"score_text": score_text}, max_steps=100_000)
print(res["ok"], res["value"], res["required_ffi"])
```

- **`flow_lang.check(code)`** — static type, contract proof, and capability inspection (returns machine-applicable `"replacement"` patches on errors).
- **`flow_lang.inspect(code)`** — full AST schema, `std_modules`, `enabled_features`, `required_capabilities`, and `contract_proofs`.
- **`flow_lang.run(code, *, host_fns=..., allow_read=..., allow_write=..., allow_net=..., allow_env=..., allow_db=..., allow_wasm=..., max_steps=500_000, mock_clock_ms=...)`** — executes in-process with deny-by-default sandboxing, proven `ensure` elision, and strict Python boundary validation (`bool` is rejected where `Int` is expected). Wheel size: `~0.63 MB` (CPython 3.14 Windows).

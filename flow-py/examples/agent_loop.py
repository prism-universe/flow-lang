"""Minimal AI-agent auto-repair + sandboxed execution example using flow_lang (PyO3)."""

import flow_lang


def classify_sentiment(text: str) -> dict:
    # Real apps can call an ML model, DB, or internal service here.
    label = "positive" if "great" in text.lower() else "neutral"
    return {"tag": "Ok", "payload": label}


def run_agent_script(code: str) -> dict:
    # 1. Inspect statically before executing (zero side effects).
    info = flow_lang.check(code)
    if not info["ok"]:
        err = info["error"]
        print(f"Static error [{err['code']}]: {err['message']}")
        if err.get("replacement"):
            print(f"Auto-repair patch available: {err['replacement']!r}")
        return info

    print("Capabilities requested:", info["required_capabilities"])
    print("Contract proofs:", info["contract_proofs"])

    # 2. Execute sandboxed in-process at Rust speed.
    return flow_lang.run(
        code,
        host_fns={"classify": classify_sentiment},
        max_steps=100_000,
    )


if __name__ == "__main__":
    script = """
extern fn classify(text: String) -> Result<String, String>
  require len_str(text) > 0

fn safe_bonus(n: Int) -> Int
  ensure result >= 0
{
  if n < 0 { 0 } else { n }
}

let sentiment = match classify("Flow feels great!") {
  Ok(s) => s
  Err(e) => "error:" + e
}
print(sentiment + ":" + str(safe_bonus(10)))
sentiment
"""
    result = run_agent_script(script)
    print("Result:", result)

# Flow Examples Cookbook

A curated progression of Flow programs with concise explanations—from first pipeline to proven contracts, ADTs, sandboxing, and polyglot interop.

---

## 1. Hello Pipeline (No Semicolons, No Boilerplate)

```text
fn shout(name: String) -> String {
  "HELLO, " + name + "!"
}

"world"
  |> shout()
  |> print()
```
**What it shows:**
- No `main()` wrapper and no semicolons.
- `|>` passes the left-hand value as the first argument of the right-hand call.
- Multi-line pipelines work naturally with `|>` at the start of each line.

---

## 2. Statically Proven Contracts (`abs_val` & `clamp`)

```text
fn abs_val(x: Int) -> Int
  ensure result >= 0
{
  if x < 0 { -x } else { x }
}

fn clamp(x: Int) -> Int
  ensure result >= 0 && result <= 100
{
  if x < 0 { 0 } else if x > 100 { 100 } else { x }
}

print(abs_val(-42))
print(clamp(150))
```
**What it shows:**
- Running `flow verify --json` (or `flow inspect --json`) marks **both** `ensure` postconditions as `"status": "proven"` at compile time via interval + relational analysis — zero external solver required. The relational form (`fn clamp(v: Int, lo: Int, hi: Int) -> Int require lo <= hi ensure result >= lo && result <= hi`) is also statically proven.
- If a caller violates `require` with known constants or narrowed ranges, `flow check` rejects it immediately with `C001`.

---

## 3. Immutable Records, `Result<T, E>`, and `?` Error Propagation

```text
type User {
  name: String
  balance: Float
}

fn charge(u: User, amount: Float) -> Result<Float, String>
  require amount >= 0.0
{
  if u.balance < amount {
    Err("Insufficient funds for " + u.name)
  } else {
    Ok(u.balance - amount)
  }
}

fn checkout(u: User, price: Float) -> Result<String, String> {
  let remaining = charge(u, price)?
  Ok(u.name + " paid " + str(price) + ", left: " + str(remaining))
}

let alice = User { name: "Alice", balance: 50.0 }
match checkout(alice, 39.99) {
  Ok(msg) => print(msg)
  Err(e) => print("Rejected: " + e)
}
```
**What it shows:**
- Zero `null`, zero exceptions—every failure path is in the return type.
- `?` unwraps `Ok(v)` or early-returns `Err(e)` (unwinding any partial stack operands cleanly).
- `match` forces both `Ok` and `Err` to be handled.

---

## 4. Generic ADTs (`enum Option<T>`) & Recursive Data (`JsonValue`)

```text
enum Option<T> {
  Some(T)
  None
}

enum JsonValue {
  JNull
  JNum(Float)
  JStr(String)
  JArr(List<JsonValue>)
}

fn count_nodes(v: JsonValue) -> Int {
  match v {
    JNull => 1
    JNum(_) => 1
    JStr(_) => 1
    JArr(xs) => 1 + (xs |> map(count_nodes) |> reduce(0, |a, b| => a + b))
  }
}

let doc = JArr([JNull, JStr("hi"), JArr([JNum(1.0), JNum(2.0)])])
print("Nodes: " + str(count_nodes(doc)))
```
**What it shows:**
- Generic enums (`Option<T>`) and recursive enums (`JArr(List<JsonValue>)`) share one uniform type-erased bytecode representation (`MAKE_VARIANT`, `CHECK_TAG`, `UNWRAP_PAYLOAD`).
- Forgetting any variant produces `T014: Non-exhaustive match; missing variants: ...`.

---

## 5. Immutable Key-Value Maps (`std/map`)

```text
import "std/map"

let base: Map<String, Int> = map_new() |> map_set("ada", 10)
let updated = base
  |> map_set("grace", 25)
  |> map_set("linus", 40)
  |> map_remove("ada")

print("base len: " + str(map_len(base)))
print("updated keys: " + str(map_keys(updated)))
match map_get(updated, "grace") {
  Ok(score) => print("grace = " + str(score))
  Err(e) => print("missing: " + e)
}
```
**What it shows:**
- `std/map` is backed by a deterministic sorted `BTreeMap`.
- Every operation returns a new immutable map—`base` stays `1` entry!
- `map_get` returns `Result<V, String>`, preventing missing-key crashes.

---

## 6. Safe CSV/File Pipeline with `flow.toml` Sandboxing

See the full runnable project in [`flow-rs/examples/ai_pipeline/`](../flow-rs/examples/ai_pipeline/main.fl):
- `flow.toml` grants only `allow_read = ["./data"]` and `max_steps = 500000`.
- `main.fl` reads `./data/orders.csv`, parses rows with `std/csv`, validates each row into a typed `ParseOutcome` enum, summarizes valid totals (`valid=3 total=430`), and includes a built-in `test` block!

Run it:
```powershell
cd flow-rs/examples/ai_pipeline
flow run main.fl
flow test main.fl
flow verify --json main.fl
flow inspect --json main.fl
```

---

## 7. Polyglot Interop (`extern "cmd:..."`)

```text
extern "cmd:python worker.py" fn py_analyze(text: String) -> Result<String, String>
  require len_str(text) > 0

print(match py_analyze("hello") {
  Ok(out) => out
  Err(e) => "blocked or failed: " + e
})
```
**What it shows:**
- With zero flags (`flow run`), Flow denies the call and returns `Err("Permission denied: ffi.call is disabled ...")`.
- With `flow run --allow-ffi="cmd:*"`, Flow serializes `["hello"]` to `stdin`, runs `worker.py`, validates the return value, and prints `py:HELLO:5`.

---

## 8. Built-In Tests & Contracts

```text
fn safe_div(a: Int, b: Int) -> Result<Int, String> {
  if b == 0 {
    Err("division by zero")
  } else {
    Ok(a / b)
  }
}

test "divides positive ints" {
  match safe_div(20, 4) {
    Ok(v) => assert(v == 5, "expected 5")
    Err(e) => assert(false, e)
  }
}

test "rejects division by zero" {
  match safe_div(1, 0) {
    Ok(_) => assert(false, "should fail")
    Err(_) => assert(true, "ok")
  }
}
```
Run with `flow test <file.fl>` (or `flow test tests/ --changed` to discover all `*.fl` files and skip unchanged suites via SHA-256 + import hashing) — each `test` block executes in isolation on a fresh VM (`~1–2 ms` on small suites). Run `flow gate . --strict-policy` for the full `fmt --check` (advisory unless `--strict-fmt`) → `check` → `verify` → `test` loop, or `flow guide --ai` to bootstrap an AI agent.

---

## 9. Higher-Order Functions & Lexical Closures

```text
fn make_adder(base: Int) -> (Int) -> Int {
  |x| => base + x
}

let add10 = make_adder(10)
let nums = [1, 2, 3] |> map(add10)
print(nums)  // [11, 12, 13]
```
**What it shows:**
- First-class functions with immutable upvalue capture.
- Works identically even if `base` is later shadowed in an outer scope.

---

## 10. Configs, RFC 4180 CSV, HMAC Webhooks & `std/test`

```text
import "std/csv"
import "std/toml"
import "std/hash"
import "std/test"

test "config, csv, and webhook signing" {
  let cfg = "[server]\nport = 8080\n"
  assert_eq(toml_get_int(cfg, "server.port"), Ok(8080), "toml port")

  let rows = match csv_parse("name,note\n\"Ada, L.\",\"said \"\"hi\"\"\"\n") {
    Ok(r) => r
    Err(_) => []
  }
  assert_eq(len(rows), 2, "two csv rows")
  assert_eq(rows[1][0], "Ada, L.", "quoted comma preserved")

  let sig = hmac_sha256("Jefe", "what do ya want for nothing?")
  assert_eq(sig, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "hmac-sha256")
  assert_eq(approx_eq(0.1 + 0.2, 0.3, 0.0001), true, "float tolerance")
}
```
**What it shows:**
- Pure zero-dependency modules for everyday orchestration: RFC 4180 CSV, TOML/YAML configs, HMAC-SHA256 / SHA-512 signing, and readable assertion helpers (`assert_eq`, `assert_ok`, `assert_err`, `approx_eq`).

---

## 11. Hardened HTTP Handler, Route Matching & Webhook Verification (`flow serve`)

```text
import "std/http"
import "std/url"
import "std/hash"
import "std/map"

fn handle(req: HttpReq) -> HttpResp {
  if req.path == "/events" {
    resp_sse(["ready", "tick"])
  } else if req.path == "/webhook" {
    let sig = match map_get(req.headers, "x-signature-256") {
      Ok(v) => v
      Err(_) => ""
    }
    if !verify_hmac_sha256("whsec_demo", req.body, sig) {
      resp_text(401, "invalid signature")
    } else {
      resp_json(200, "{\"accepted\":true}")
    }
  } else {
    match route_match("/users/:id", req.path) {
      Ok(params) => {
        let id = match map_get(params, "id") {
          Ok(v) => v
          Err(_) => ""
        }
        resp_json(200, "{\"user_id\":\"" + id + "\"}") |> resp_with_cors("https://app.example.com")
      }
      Err(_) => resp_text(404, "not found")
    }
  }
}
```
Run locally with rate limiting, bounded worker pool, and automatic redacted failure capture:
```sh
flow serve server.fl --host 127.0.0.1 --port 8080 --workers 4 --rate-limit 50 --record-failures=./failures
flow replay-http ./failures/<req_id>.req.json server.fl --body='{"event":"paid"}' --json
```
*(Note: add `--features tls` with `--tls-cert=` / `--tls-key=` for native TLS 1.3 serving, or `--ws-fn=<name>` for zero-dep RFC 6455 WebSockets. `req: HttpReq` and `msg: WsMsg` are automatically tainted under the `T025` firewall. `replay-http` also auto-discovers a sibling `<req_id>.trace.json` and reads sibling `flow.toml` policy.)*

---

## 12. Signed Proof-Carrying Bytecode (`flow keygen` / `--sign` / `--pubkey`)

```sh
# Requires --features crypto (included in `full` release builds)
flow keygen --out=release
flow build server.fl --out=server.flb --sign=release.ed25519.key
flow verify server.flb --pubkey=release.ed25519.pub --strict-policy -v
flow run server.flb --pubkey=release.ed25519.pub --strict-policy
```
**What it shows:**
- `flow keygen` creates a no-clobber Ed25519 keypair (`0600` private key on Unix).
- `flow build --sign` appends a 101-byte `FSIG` trailer covering the entire `FLB2` core; `flow verify` auto-verifies any present `FSIG` trailer (exiting `4` on tampering or mismatch) and `-v` prints every contract's `[PROVEN]`/`[RUNTIME]` status.

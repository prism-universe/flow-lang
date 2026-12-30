//! In-memory integration tests for Flow's zero-dependency LSP server (`flow lsp`).

use std::io::Cursor;

use flow::lsp::handle_lsp_stream;

fn frame(json: &str) -> Vec<u8> {
    format!("Content-Length: {}\r\n\r\n{}", json.len(), json).into_bytes()
}

fn parse_responses(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let header_end = rest.windows(4).position(|w| w == b"\r\n\r\n").expect("valid LSP framing");
        let header = std::str::from_utf8(&rest[..header_end]).unwrap();
        let len: usize = header
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length:").map(|v| v.trim().parse().unwrap()))
            .unwrap();
        let start = i + header_end + 4;
        let body = std::str::from_utf8(&bytes[start..start + len]).unwrap().to_string();
        out.push(body);
        i = start + len;
    }
    out
}

fn json_str(s: &str) -> String {
    flow::error::json_escape(s)
}

#[test]
fn test_lsp_full_lifecycle() {
    let doc = "fn clamp_pos(v: Int) -> Int\n  require v >= -100\n  ensure result >= 0\n{\n  if v < 0 { 0 } else { v }\n}\nlet x = clamp_pos(5)\n";
    let mut input = Vec::new();
    input.extend_from_slice(&frame(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#));
    input.extend_from_slice(&frame(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///test.fl","languageId":"flow","version":1,"text":{}}}}}}}"#,
        json_str(doc)
    )));
    // Hover over `clamp_pos` on line 0 col 4
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///test.fl"},"position":{"line":0,"character":4}}}"#,
    ));
    // Definition of `clamp_pos` from line 6 col 10
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/definition","params":{"textDocument":{"uri":"file:///test.fl"},"position":{"line":6,"character":10}}}"#,
    ));
    // Document symbols
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":"file:///test.fl"}}}"#,
    ));
    // Formatting
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":5,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///test.fl"}}}"#,
    ));
    // didChange introducing Unit typo -> triggers T007 with replacement "()"
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///test.fl","version":2},"contentChanges":[{"text":"let u = Unit\n"}]}}"#,
    ));
    // Request Quick Fix codeAction at line 0 col 8..12
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":6,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///test.fl"},"range":{"start":{"line":0,"character":8},"end":{"line":0,"character":12}}}}"#,
    ));
    input.extend_from_slice(&frame(r#"{"jsonrpc":"2.0","id":7,"method":"shutdown"}"#));
    input.extend_from_slice(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(input);
    let mut output = Vec::new();
    handle_lsp_stream(&mut reader, &mut output);
    let msgs = parse_responses(&output);

    assert!(msgs[0].contains("\"hoverProvider\":true"), "{}", msgs[0]);
    assert!(msgs[0].contains("\"definitionProvider\":true"), "{}", msgs[0]);
    assert!(msgs[0].contains("\"documentSymbolProvider\":true"), "{}", msgs[0]);
    assert!(msgs[0].contains("\"codeActionProvider\":true"), "{}", msgs[0]);
    assert!(msgs[0].contains("\"documentFormattingProvider\":true"), "{}", msgs[0]);

    // didOpen clean diagnostics
    assert!(msgs[1].contains("\"diagnostics\":[]"), "{}", msgs[1]);
    // Hover contains signature and contract proof badge (proven!)
    assert!(msgs[2].contains("fn clamp_pos(v: Int) -> Int"), "{}", msgs[2]);
    assert!(msgs[2].contains("proven"), "{}", msgs[2]);
    // Definition points to line 0
    assert!(msgs[3].contains("\"line\":0"), "{}", msgs[3]);
    // Document symbols contain clamp_pos and x
    assert!(msgs[4].contains("\"name\":\"clamp_pos\""), "{}", msgs[4]);
    assert!(msgs[4].contains("\"name\":\"x\""), "{}", msgs[4]);
    // Formatting returns array
    assert!(msgs[5].contains("\"result\":["), "{}", msgs[5]);
    // didChange diagnostic includes T007 + replacement
    assert!(msgs[6].contains("\"code\":\"T007\""), "{}", msgs[6]);
    assert!(msgs[6].contains("\"replacement\":\"()\""), "{}", msgs[6]);
    // codeAction emits quickfix replacing with ()
    assert!(msgs[7].contains("\"kind\":\"quickfix\""), "{}", msgs[7]);
    assert!(msgs[7].contains("\"newText\":\"()\""), "{}", msgs[7]);
    // shutdown
    assert!(msgs[8].contains("\"result\":null"), "{}", msgs[8]);
}

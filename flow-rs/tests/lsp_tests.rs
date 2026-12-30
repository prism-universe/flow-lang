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

#[test]
fn test_lsp_phase25_features() {
    let doc = concat!(
        "import \"std/ba\"\n",
        "// add_pair comment should NOT be renamed\n",
        "fn add_pair(a: Int, b: Int) -> Int {\n",
        "  a + b\n",
        "}\n",
        "let label = \"add_pair\"\n",
        "let total = add_pair(1, 2)\n",
    );
    let mut input = Vec::new();
    input.extend_from_slice(&frame(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#));
    input.extend_from_slice(&frame(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///p25.fl","languageId":"flow","version":1,"text":{}}}}}}}"#,
        json_str(doc)
    )));
    // Completion inside `import "std/ba"` (line 0 col 14)
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///p25.fl"},"position":{"line":0,"character":14}}}"#,
    ));
    // Completion for prefix `add_` (line 6 col 16)
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///p25.fl"},"position":{"line":6,"character":16}}}"#,
    ));
    // Signature help inside `add_pair(1, 2)` after comma (line 6 col 24)
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/signatureHelp","params":{"textDocument":{"uri":"file:///p25.fl"},"position":{"line":6,"character":24}}}"#,
    ));
    // prepareRename on `add_pair` (line 2 col 5)
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":5,"method":"textDocument/prepareRename","params":{"textDocument":{"uri":"file:///p25.fl"},"position":{"line":2,"character":5}}}"#,
    ));
    // rename `add_pair` -> `sum_pair` (must produce 2 edits, skipping comment & string!)
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":6,"method":"textDocument/rename","params":{"textDocument":{"uri":"file:///p25.fl"},"position":{"line":2,"character":5},"newName":"sum_pair"}}"#,
    ));
    // semanticTokens/full
    input.extend_from_slice(&frame(
        r#"{"jsonrpc":"2.0","id":7,"method":"textDocument/semanticTokens/full","params":{"textDocument":{"uri":"file:///p25.fl"}}}"#,
    ));
    input.extend_from_slice(&frame(r#"{"jsonrpc":"2.0","id":8,"method":"shutdown"}"#));
    input.extend_from_slice(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(input);
    let mut output = Vec::new();
    handle_lsp_stream(&mut reader, &mut output);
    let msgs = parse_responses(&output);

    assert!(msgs[0].contains("\"completionProvider\""), "{}", msgs[0]);
    assert!(msgs[0].contains("\"signatureHelpProvider\""), "{}", msgs[0]);
    assert!(msgs[0].contains("\"renameProvider\""), "{}", msgs[0]);
    assert!(msgs[0].contains("\"semanticTokensProvider\""), "{}", msgs[0]);

    // import completion returns std/base64
    assert!(msgs[2].contains("\"label\":\"std/base64\""), "{}", msgs[2]);
    // identifier completion returns add_pair
    assert!(msgs[3].contains("\"label\":\"add_pair\""), "{}", msgs[3]);
    // signatureHelp shows activeParameter: 1 for second arg
    assert!(msgs[4].contains("fn add_pair(a: Int, b: Int) -> Int"), "{}", msgs[4]);
    assert!(msgs[4].contains("\"activeParameter\":1"), "{}", msgs[4]);
    // prepareRename returns placeholder add_pair
    assert!(msgs[5].contains("\"placeholder\":\"add_pair\""), "{}", msgs[5]);
    // rename returns exactly 2 edits (definition line 2 + call line 6), NOT comment or string!
    assert_eq!(msgs[6].matches("\"newText\":\"sum_pair\"").count(), 2, "{}", msgs[6]);
    // semanticTokens returns non-empty 5-tuple delta array
    let data_start = msgs[7].find("\"data\":[").expect(&msgs[7]) + 8;
    let data_end = msgs[7][data_start..].find(']').unwrap() + data_start;
    let count = msgs[7][data_start..data_end].split(',').filter(|s| !s.is_empty()).count();
    assert!(count > 0 && count % 5 == 0, "bad semantic token array length {}: {}", count, msgs[7]);
}

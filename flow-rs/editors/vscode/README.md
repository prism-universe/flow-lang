# Flow Language for VS Code

Rich editor support for **Flow (`.fl`)** powered by the zero-dependency `flow lsp` server:

- Syntax highlighting & bracket/comment configuration
- Live type, exhaustiveness, and contract diagnostics (`require` / `ensure`)
- **Hover:** inferred signatures, static contract proof badges (`proven` / `runtime`), and capability gates
- **Go to Definition** (`F12`) for `fn`, `extern fn`, `type`, `enum`, variants, and top-level `let`
- **Document Outline** (`Ctrl+Shift+O`)
- **Quick Fix** code actions applying Flow's machine-applicable `"replacement"` patches
- **Format Document** (`Shift+Alt+F`) via `flow fmt`

## Requirements

Install the Flow CLI binary (`flow` / `flow.exe`) and ensure it is on your `PATH`, or configure `flow.executablePath` in VS Code Settings.

## Local Build & Packaging

```sh
cd flow-rs/editors/vscode
npm install
npm run compile
npx @vscode/vsce package
```

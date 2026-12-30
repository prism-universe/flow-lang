# Flow Language (Prism) for VS Code

Extension ID: `prism-flow-lang`. Rich editor support for **Flow (`.fl`)** powered by the zero-dependency `flow lsp` server:

- Syntax highlighting & bracket/comment configuration
- Live type, exhaustiveness, and contract diagnostics (`require` / `ensure`)
- **Hover:** inferred signatures, static contract proof badges (`proven` / `runtime`), and capability gates
- **Go to Definition** (`F12`) for `fn`, `extern fn`, `type`, `enum`, variants, and top-level `let` — including **cross-file jumps** into imported `.fl` modules
- **Document Outline** (`Ctrl+Shift+O`)
- **Autocomplete / Completion** for keywords, user symbols, `import "std/..."`, and all `std/*` builtins
- **Signature Help** (active parameter hints while typing `(` and `,`)
- **Rename Symbol** (`F2`, token-based — never touches strings or comments)
- **Semantic Tokens** for rich highlighting of types, enums, variants, functions, and parameters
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

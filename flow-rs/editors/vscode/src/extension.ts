import * as vscode from "vscode";
import {
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
} from "vscode-languageclient/node";

let client: LanguageClient | undefined;

async function startClient(context: vscode.ExtensionContext): Promise<void> {
  const cfg = vscode.workspace.getConfiguration("flow");
  const command = cfg.get<string>("executablePath", "flow");

  const serverOptions: ServerOptions = {
    command,
    args: ["lsp"],
    // Omit `transport`: vscode-languageclient defaults Executable servers to stdio
    // and only appends `--stdio` when `transport: TransportKind.stdio` is explicitly set.
  };

  const clientOptions: LanguageClientOptions = {
    documentSelector: [{ scheme: "file", language: "flow" }],
    synchronize: {
      fileEvents: vscode.workspace.createFileSystemWatcher("**/*.{fl,toml}"),
    },
  };

  client = new LanguageClient("flow-lsp", "Flow Language Server", serverOptions, clientOptions);
  try {
    await client.start();
  } catch (err) {
    const choice = await vscode.window.showErrorMessage(
      `Failed to start Flow Language Server ('${command} lsp'). Ensure Flow is installed and on PATH, or set "flow.executablePath".`,
      "Open Settings"
    );
    if (choice === "Open Settings") {
      await vscode.commands.executeCommand("workbench.action.openSettings", "flow.executablePath");
    }
    console.error("Flow LSP start failed:", err);
  }
  context.subscriptions.push({
    dispose: () => {
      if (client) {
        void client.stop();
      }
    },
  });
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  context.subscriptions.push(
    vscode.commands.registerCommand("flow.restartServer", async () => {
      if (client) {
        await client.stop();
        client = undefined;
      }
      await startClient(context);
      void vscode.window.showInformationMessage("Flow Language Server restarted.");
    })
  );

  await startClient(context);
}

export async function deactivate(): Promise<void> {
  if (client) {
    await client.stop();
    client = undefined;
  }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
// Minimal zero-dependency VS Code extension wiring `wimp lsp` diagnostics & hover.
const cp = require("child_process");
const vscode = require("vscode");

let clientProc;
let diags;
let nextId = 1;
const pending = new Map();
let buf = Buffer.alloc(0);

function send(msg) {
  if (!clientProc || clientProc.killed) return;
  const payload = Buffer.from(JSON.stringify(msg), "utf8");
  clientProc.stdin.write(`Content-Length: ${payload.length}\r\n\r\n`);
  clientProc.stdin.write(payload);
}

function handleData(chunk) {
  buf = Buffer.concat([buf, chunk]);
  while (true) {
    const hdrEnd = buf.indexOf("\r\n\r\n");
    if (hdrEnd < 0) return;
    const m = buf.slice(0, hdrEnd).toString("utf8").match(/Content-Length:\s*(\d+)/i);
    if (!m) { buf = buf.slice(hdrEnd + 4); continue; }
    const len = parseInt(m[1], 10);
    if (buf.length < hdrEnd + 4 + len) return;
    const body = buf.slice(hdrEnd + 4, hdrEnd + 4 + len).toString("utf8");
    buf = buf.slice(hdrEnd + 4 + len);
    const msg = JSON.parse(body);
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg.result);
      pending.delete(msg.id);
    } else if (msg.method === "textDocument/publishDiagnostics" && msg.params) {
      const uri = vscode.Uri.parse(msg.params.uri);
      const list = (msg.params.diagnostics || []).map((d) => {
        const range = new vscode.Range(d.range.start.line, d.range.start.character, d.range.end.line, d.range.end.character);
        const sev = d.severity === 1 ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
        const item = new vscode.Diagnostic(range, `[${d.code}] ${d.message}`, sev);
        item.source = "wimp";
        return item;
      });
      diags.set(uri, list);
    }
  }
}

function activate(ctx) {
  const bin = vscode.workspace.getConfiguration("wimp").get("serverPath", "wimp");
  diags = vscode.languages.createDiagnosticCollection("wimp");
  clientProc = cp.spawn(bin, ["lsp"], { stdio: ["pipe", "pipe", "ignore"] });
  clientProc.stdout.on("data", handleData);
  send({ jsonrpc: "2.0", id: nextId++, method: "initialize", params: {} });

  const sync = (doc) => {
    if (doc.languageId !== "wimp" && doc.languageId !== "wsec") return;
    send({ jsonrpc: "2.0", method: "textDocument/didOpen", params: { textDocument: { uri: doc.uri.toString(), text: doc.getText() } } });
  };
  ctx.subscriptions.push(
    diags,
    vscode.workspace.onDidOpenTextDocument(sync),
    vscode.workspace.onDidChangeTextDocument((e) => sync(e.document)),
    vscode.languages.registerHoverProvider(["wimp", "wsec"], {
      provideHover(doc, pos) {
        return new Promise((resolve) => {
          const id = nextId++;
          pending.set(id, (res) => {
            if (res && res.contents && res.contents.value) {
              resolve(new vscode.Hover(new vscode.MarkdownString(res.contents.value)));
            } else {
              resolve(null);
            }
          });
          send({ jsonrpc: "2.0", id, method: "textDocument/hover", params: { textDocument: { uri: doc.uri.toString() }, position: { line: pos.line, character: pos.character } } });
        });
      },
    }),
    vscode.languages.registerCodeActionsProvider(["wimp", "wsec"], {
      provideCodeActions(doc) {
        return new Promise((resolve) => {
          const id = nextId++;
          pending.set(id, (res) => {
            if (!Array.isArray(res)) return resolve([]);
            resolve(res.map((a) => {
              const act = new vscode.CodeAction(a.title, vscode.CodeActionKind.QuickFix);
              const edit = new vscode.WorkspaceEdit();
              const changes = (a.edit && a.edit.changes) || {};
              for (const [uriStr, edits] of Object.entries(changes)) {
                const target = vscode.Uri.parse(uriStr);
                for (const e of edits) {
                  const rng = new vscode.Range(e.range.start.line, e.range.start.character, e.range.end.line, e.range.end.character);
                  edit.replace(target, rng, e.newText);
                }
              }
              act.edit = edit;
              return act;
            }));
          });
          send({ jsonrpc: "2.0", id, method: "textDocument/codeAction", params: { textDocument: { uri: doc.uri.toString() } } });
        });
      },
    })
  );
  vscode.workspace.textDocuments.forEach(sync);
}

function deactivate() {
  if (clientProc) { send({ jsonrpc: "2.0", id: nextId++, method: "shutdown", params: null }); clientProc.kill(); }
}

module.exports = { activate, deactivate };

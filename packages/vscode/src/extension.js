"use strict";

const path = require("node:path");
const vscode = require("vscode");
const {
  auditWorkspaceMcpConfigs,
  mapFindingsToDiagnostics,
  parseCallChain,
  runKaavalAudit,
} = require("./core");

class FindingTreeItem extends vscode.TreeItem {
  constructor(label, description, collapsibleState, command, contextValue) {
    super(label, collapsibleState);
    this.description = description;
    this.command = command;
    this.contextValue = contextValue;
  }
}

class FindingsProvider {
  constructor() {
    this._onDidChangeTreeData = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._onDidChangeTreeData.event;
    this.workspaceRoot = "";
    this.findings = [];
  }

  update(workspaceRoot, findings) {
    this.workspaceRoot = workspaceRoot;
    this.findings = Array.isArray(findings) ? findings : [];
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element) {
    return element;
  }

  getChildren(element) {
    if (!element) {
      if (this.findings.length === 0) {
        return [
          new FindingTreeItem(
            "No findings loaded",
            "Run Kaaval: Run Offline Supply Chain Audit",
            vscode.TreeItemCollapsibleState.None
          ),
        ];
      }
      return this.findings.map((finding) => {
        const steps = parseCallChain(finding.call_chain);
        const state =
          steps.length > 0
            ? vscode.TreeItemCollapsibleState.Collapsed
            : vscode.TreeItemCollapsibleState.None;
        const item = new FindingTreeItem(
          `${finding.advisory_id} (${finding.package}@${finding.version || "unpinned"})`,
          `${finding.urgency} | ${finding.reachability}`,
          state,
          undefined,
          "finding"
        );
        item.tooltip = `${finding.reason}\nAction: ${finding.remediation || "Review advisory"}`;
        item._steps = steps;
        item._finding = finding;
        return item;
      });
    }

    if (element._steps) {
      return element._steps.map((step) => {
        const cmd =
          step.file && this.workspaceRoot
            ? {
                command: "kaavalAudit.openLocation",
                title: "Open call-chain step",
                arguments: [path.join(this.workspaceRoot, step.file), step.line],
              }
            : undefined;
        return new FindingTreeItem(
          step.symbol || step.raw,
          step.file ? `${step.file}:${step.line}` : "",
          vscode.TreeItemCollapsibleState.None,
          cmd,
          "callChainStep"
        );
      });
    }

    return [];
  }
}

class WorkspaceRisksProvider {
  constructor() {
    this._onDidChangeTreeData = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._onDidChangeTreeData.event;
    this.workspaceRoot = "";
    this.risks = [];
  }

  update(workspaceRoot, risks) {
    this.workspaceRoot = workspaceRoot;
    this.risks = Array.isArray(risks) ? risks : [];
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element) {
    return element;
  }

  getChildren() {
    if (this.risks.length === 0) {
      return [
        new FindingTreeItem(
          "No MCP/plugin config risks detected",
          "Offline workspace check",
          vscode.TreeItemCollapsibleState.None
        ),
      ];
    }
    return this.risks.map((risk) => {
      const cmd = this.workspaceRoot
        ? {
            command: "kaavalAudit.openLocation",
            title: "Open config location",
            arguments: [path.join(this.workspaceRoot, risk.file), risk.line],
          }
        : undefined;
      const item = new FindingTreeItem(
        `${risk.subject} (${risk.severity})`,
        `${risk.file}:${risk.line}`,
        vscode.TreeItemCollapsibleState.None,
        cmd,
        "workspaceRisk"
      );
      item.tooltip = `${risk.message}\nFix: ${risk.remediation}`;
      return item;
    });
  }
}

function getWorkspaceRoot() {
  const folders = vscode.workspace.workspaceFolders;
  return folders && folders.length > 0 ? folders[0].uri.fsPath : "";
}

function getConfig() {
  const cfg = vscode.workspace.getConfiguration("kaavalAudit");
  return {
    binaryPath: cfg.get("binaryPath", "kaaval-audit"),
    feedPath: cfg.get("feedPath", ""),
    symbolsPath: cfg.get("symbolsPath", ""),
    enableMcpChecks: cfg.get("enableMcpChecks", true),
  };
}

function toVscodeSeverity(level) {
  if (level === "error") {
    return vscode.DiagnosticSeverity.Error;
  }
  if (level === "warning") {
    return vscode.DiagnosticSeverity.Warning;
  }
  return vscode.DiagnosticSeverity.Information;
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection("kaaval-audit");
  const output = vscode.window.createOutputChannel("Kaaval Audit");
  const findingsProvider = new FindingsProvider();
  const risksProvider = new WorkspaceRisksProvider();

  context.subscriptions.push(
    diagnostics,
    output,
    vscode.window.registerTreeDataProvider("kaavalAudit.findings", findingsProvider),
    vscode.window.registerTreeDataProvider("kaavalAudit.workspaceRisks", risksProvider)
  );

  async function scanWorkspace() {
    const root = getWorkspaceRoot();
    if (!root) {
      vscode.window.showWarningMessage("Open a workspace folder before running Kaaval Audit.");
      return;
    }
    const cfg = getConfig();
    diagnostics.clear();

    if (cfg.enableMcpChecks) {
      const risks = auditWorkspaceMcpConfigs(root);
      risksProvider.update(root, risks);
      for (const risk of risks) {
        const uri = vscode.Uri.file(path.join(root, risk.file));
        const lineIdx = Math.max(0, risk.line - 1);
        const existing = diagnostics.get(uri) || [];
        const diag = new vscode.Diagnostic(
          new vscode.Range(lineIdx, 0, lineIdx, 200),
          `Kaaval MCP check [${risk.subject}]: ${risk.message}`,
          risk.severity === "high"
            ? vscode.DiagnosticSeverity.Warning
            : vscode.DiagnosticSeverity.Information
        );
        diag.source = "kaaval-audit";
        diagnostics.set(uri, [...existing, diag]);
      }
    } else {
      risksProvider.update(root, []);
    }

    if (!cfg.feedPath) {
      vscode.window.showInformationMessage(
        "Set kaavalAudit.feedPath to a local kaaval-audit-feed-v1 cache directory to run dependency reachability triage."
      );
      return;
    }

    try {
      const result = await runKaavalAudit({
        binaryPath: cfg.binaryPath,
        projectDir: root,
        feedPath: cfg.feedPath,
        symbolsPath: cfg.symbolsPath,
        json: true,
      });
      const report = result.report || { summary: "No data", findings: [] };
      findingsProvider.update(root, report.findings);

      const grouped = mapFindingsToDiagnostics(report);
      for (const [relFile, entries] of grouped.entries()) {
        const uri = vscode.Uri.file(path.join(root, relFile));
        const existing = diagnostics.get(uri) || [];
        const added = entries.map((entry) => {
          const lineIdx = Math.max(0, entry.line - 1);
          const diag = new vscode.Diagnostic(
            new vscode.Range(lineIdx, 0, lineIdx, 200),
            entry.message,
            toVscodeSeverity(entry.severity)
          );
          diag.source = "kaaval-audit";
          diag.code = entry.advisoryId;
          return diag;
        });
        diagnostics.set(uri, [...existing, ...added]);
      }

      output.clear();
      output.appendLine(`Kaaval Audit: ${report.summary}`);
      output.appendLine(`Blocking findings: ${report.blocking_count || 0}`);
      vscode.window.showInformationMessage(`Kaaval Audit complete: ${report.summary}`);
    } catch (err) {
      vscode.window.showErrorMessage(String(err.message || err));
    }
  }

  async function exportOpenVex() {
    const root = getWorkspaceRoot();
    const cfg = getConfig();
    if (!root || !cfg.feedPath) {
      vscode.window.showWarningMessage(
        "Open a workspace and configure kaavalAudit.feedPath before exporting OpenVEX."
      );
      return;
    }
    const target = await vscode.window.showSaveDialog({
      defaultUri: vscode.Uri.file(path.join(root, "kaaval-audit.openvex.json")),
      filters: { "OpenVEX JSON": ["json"] },
    });
    if (!target) {
      return;
    }
    try {
      await runKaavalAudit({
        binaryPath: cfg.binaryPath,
        projectDir: root,
        feedPath: cfg.feedPath,
        symbolsPath: cfg.symbolsPath,
        vexOut: target.fsPath,
        json: true,
      });
      vscode.window.showInformationMessage(`Exported OpenVEX statements to ${target.fsPath}`);
    } catch (err) {
      vscode.window.showErrorMessage(String(err.message || err));
    }
  }

  async function previewSafeUpgrades() {
    const root = getWorkspaceRoot();
    const cfg = getConfig();
    if (!root || !cfg.feedPath) {
      vscode.window.showWarningMessage(
        "Open a workspace and configure kaavalAudit.feedPath before previewing safe upgrades."
      );
      return;
    }
    try {
      const result = await runKaavalAudit({
        binaryPath: cfg.binaryPath,
        projectDir: root,
        feedPath: cfg.feedPath,
        symbolsPath: cfg.symbolsPath,
        upgrades: true,
        json: false,
      });
      const doc = await vscode.workspace.openTextDocument({
        content: result.raw,
        language: "plaintext",
      });
      await vscode.window.showTextDocument(doc, { preview: true });
    } catch (err) {
      vscode.window.showErrorMessage(String(err.message || err));
    }
  }

  async function openLocation(filePath, line) {
    if (!filePath) {
      return;
    }
    const uri = vscode.Uri.file(filePath);
    const doc = await vscode.workspace.openTextDocument(uri);
    const editor = await vscode.window.showTextDocument(doc);
    const lineIdx = Math.max(0, (Number(line) || 1) - 1);
    const pos = new vscode.Position(lineIdx, 0);
    editor.selection = new vscode.Selection(pos, pos);
    editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("kaavalAudit.scanWorkspace", scanWorkspace),
    vscode.commands.registerCommand("kaavalAudit.exportOpenVex", exportOpenVex),
    vscode.commands.registerCommand("kaavalAudit.previewSafeUpgrades", previewSafeUpgrades),
    vscode.commands.registerCommand("kaavalAudit.openLocation", openLocation)
  );
}

function deactivate() {}

module.exports = { activate, deactivate };

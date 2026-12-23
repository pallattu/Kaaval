"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execFile } = require("node:child_process");

const MCP_CONFIG_CANDIDATES = [
  ".mcp.json",
  "mcp.json",
  ".vscode/mcp.json",
  ".cursor/mcp.json",
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".vscode/extensions.json",
];

/**
 * Parse a formatted call chain such as:
 * "src/index.js:2 (parse-kit.parseUnsafe) -> src/lib.js:9 (helper)"
 */
function parseCallChain(chainText) {
  if (typeof chainText !== "string" || chainText.trim() === "") {
    return [];
  }
  return chainText
    .split("->")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((raw) => {
      const m = raw.match(/^(.+?):(\d+)\s*\((.+)\)$/);
      if (!m) {
        return { file: "", line: 1, symbol: raw, raw };
      }
      return {
        file: m[1].trim(),
        line: Math.max(1, Number.parseInt(m[2], 10) || 1),
        symbol: m[3].trim(),
        raw,
      };
    });
}

/**
 * Build deterministic CLI arguments for `kaaval-audit`.
 */
function buildAuditArgs(options) {
  const args = ["--project", options.projectDir, "--feed", options.feedPath];
  if (options.symbolsPath && options.symbolsPath.trim() !== "") {
    args.push("--symbols", options.symbolsPath.trim());
  }
  if (options.vexOut && options.vexOut.trim() !== "") {
    args.push("--vex-out", options.vexOut.trim());
  }
  if (options.upgrades) {
    args.push("--upgrades");
  }
  if (options.json) {
    args.push("--json");
  }
  return args;
}

/**
 * Group findings into inline file diagnostic entries keyed by relative file path.
 */
function mapFindingsToDiagnostics(report) {
  const byFile = new Map();
  const findings = Array.isArray(report && report.findings) ? report.findings : [];

  for (const finding of findings) {
    const steps = parseCallChain(finding.call_chain);
    const firstLocated = steps.find((step) => step.file !== "");
    if (!firstLocated) {
      continue;
    }
    let severity = "info";
    if (
      finding.confirmed_malicious ||
      (finding.reachability === "reachable" &&
        (finding.severity === "high" || finding.severity === "critical"))
    ) {
      severity = "error";
    } else if (
      finding.reachability === "potentially_reachable" ||
      finding.reachability === "reachable"
    ) {
      severity = "warning";
    }

    const ver = finding.version || "unpinned";
    const chainSuffix = finding.call_chain ? ` | Call chain: ${finding.call_chain}` : "";
    const entry = {
      advisoryId: finding.advisory_id,
      package: finding.package,
      version: ver,
      file: firstLocated.file,
      line: firstLocated.line,
      severity,
      message: `${finding.advisory_id} (${finding.package}@${ver}): ${finding.reason}${chainSuffix}`,
      remediation: finding.remediation || "",
      steps,
    };

    if (!byFile.has(firstLocated.file)) {
      byFile.set(firstLocated.file, []);
    }
    byFile.get(firstLocated.file).push(entry);
  }
  return byFile;
}

function parseJsonStringValue(line) {
  const m = line.match(/^"([^"]+)"\s*:\s*"((?:\\.|[^"\\])*)"/);
  if (!m) {
    return null;
  }
  return { key: m[1], value: m[2] };
}

/**
 * Pure offline inspector for local MCP server and workspace plugin configs.
 * Extends NK-1049 checks and never leaks raw secret values.
 */
function auditMcpConfigText(content, relativePath) {
  const findings = [];
  const lines = String(content || "").split(/\r?\n/);

  lines.forEach((rawLine, index) => {
    const line = rawLine.trim();
    const lower = line.toLowerCase();
    const lineNumber = index + 1;

    const httpPos = lower.indexOf("http://");
    if (httpPos !== -1) {
      const rest = lower.slice(httpPos + 7);
      const isLocal =
        rest.startsWith("127.0.0.1") ||
        rest.startsWith("localhost") ||
        rest.startsWith("[::1]");
      if (!isLocal) {
        findings.push({
          file: relativePath,
          line: lineNumber,
          severity: "high",
          subject: "remote-http-endpoint",
          message: "Remote MCP server uses unencrypted http:// transport.",
          remediation: "Switch to https:// or bind the server to loopback.",
        });
      }
    }

    if (
      line.includes('"--allow-all"') ||
      line.includes('"--dangerously-skip-permissions"') ||
      line.includes('"/"') ||
      ((lower.includes("allow") ||
        lower.includes("permission") ||
        lower.includes("trustedtools")) &&
        line.includes('"*"'))
    ) {
      findings.push({
        file: relativePath,
        line: lineNumber,
        severity: "high",
        subject: "wildcard-permission",
        message: "MCP or plugin configuration grants broad wildcard or root permissions.",
        remediation: "Restrict paths and tool permissions to the minimum required folder.",
      });
    }

    if (
      lower.includes("@latest") ||
      (lower.includes("npx") && (line.includes('"-y"') || line.includes('"--yes"')))
    ) {
      findings.push({
        file: relativePath,
        line: lineNumber,
        severity: "medium",
        subject: "unpinned-package-exec",
        message: "Configuration launches an unpinned package dynamically at runtime.",
        remediation: "Pin an exact reviewed package version or install it locally.",
      });
    }

    if (
      (lower.includes('"sh"') ||
        lower.includes('"bash"') ||
        lower.includes('"cmd"') ||
        lower.includes('"powershell"')) &&
      (lower.includes('"-c"') || lower.includes('"/c"') || lower.includes('"-command"'))
    ) {
      findings.push({
        file: relativePath,
        line: lineNumber,
        severity: "high",
        subject: "shell-wrapper",
        message: "MCP server invokes a shell command wrapper directly.",
        remediation: "Invoke the target executable directly with fixed arguments.",
      });
    }

    if (lower.includes('"autoapprove"') && lower.includes("true")) {
      findings.push({
        file: relativePath,
        line: lineNumber,
        severity: "medium",
        subject: "autoApprove",
        message: "Tool auto-approval is enabled without interactive confirmation.",
        remediation: "Require explicit confirmation for write, shell, or network tools.",
      });
    }

    const kv = parseJsonStringValue(line);
    if (kv) {
      const upperKey = kv.key.toUpperCase();
      const looksSecret =
        upperKey.includes("API_KEY") ||
        upperKey.includes("TOKEN") ||
        upperKey.includes("SECRET") ||
        upperKey.includes("PASSWORD");
      const valLower = kv.value.toLowerCase();
      const isPlaceholder =
        kv.value === "" ||
        kv.value.startsWith("$") ||
        kv.value.startsWith("<") ||
        valLower === "changeme" ||
        valLower.startsWith("your_");
      if (looksSecret && !isPlaceholder && kv.value.length >= 8) {
        findings.push({
          file: relativePath,
          line: lineNumber,
          severity: "medium",
          subject: `env:${kv.key}`,
          message: `Hardcoded secret detected for key '${kv.key}' (value redacted).`,
          remediation: "Move secrets to the OS keychain or environment variables.",
        });
      }
    }
  });

  const fullLower = String(content || "").toLowerCase();
  const hasSubject = (subject) => findings.some((f) => f.subject === subject);

  if (
    !hasSubject("unpinned-package-exec") &&
    (fullLower.includes("@latest") ||
      (fullLower.includes("npx") && (fullLower.includes('"-y"') || fullLower.includes('"--yes"'))))
  ) {
    findings.push({
      file: relativePath,
      line: 1,
      severity: "medium",
      subject: "unpinned-package-exec",
      message: "Configuration launches an unpinned package dynamically at runtime.",
      remediation: "Pin an exact reviewed package version or install it locally.",
    });
  }

  if (
    !hasSubject("shell-wrapper") &&
    (fullLower.includes('"sh"') ||
      fullLower.includes('"bash"') ||
      fullLower.includes('"cmd"') ||
      fullLower.includes('"powershell"')) &&
    (fullLower.includes('"-c"') || fullLower.includes('"/c"') || fullLower.includes('"-command"'))
  ) {
    findings.push({
      file: relativePath,
      line: 1,
      severity: "high",
      subject: "shell-wrapper",
      message: "MCP server invokes a shell command wrapper directly.",
      remediation: "Invoke the target executable directly with fixed arguments.",
    });
  }

  if (
    !hasSubject("wildcard-permission") &&
    (fullLower.includes('"trustedtools"') || fullLower.includes('"permissions"')) &&
    fullLower.includes('"*"')
  ) {
    findings.push({
      file: relativePath,
      line: 1,
      severity: "high",
      subject: "wildcard-permission",
      message: "MCP or plugin configuration grants broad wildcard or root permissions.",
      remediation: "Restrict paths and tool permissions to the minimum required folder.",
    });
  }

  return findings;
}

/**
 * Scan known workspace MCP and IDE config files offline.
 */
function auditWorkspaceMcpConfigs(workspaceRoot) {
  const results = [];
  for (const rel of MCP_CONFIG_CANDIDATES) {
    const full = path.join(workspaceRoot, rel);
    if (!fs.existsSync(full)) {
      continue;
    }
    let stat;
    try {
      stat = fs.statSync(full);
    } catch {
      continue;
    }
    if (!stat.isFile() || stat.size > 1024 * 1024) {
      continue;
    }
    const content = fs.readFileSync(full, "utf8");
    results.push(...auditMcpConfigText(content, rel));
  }
  return results;
}

/**
 * Execute the local `kaaval-audit` binary offline via `execFile` (no shell).
 * Exit codes 0 and 2 both return structured output; exit code 1 rejects.
 */
function runKaavalAudit(options) {
  const binary = options.binaryPath || "kaaval-audit";
  const args = buildAuditArgs(options);

  return new Promise((resolve, reject) => {
    execFile(
      binary,
      args,
      { maxBuffer: 16 * 1024 * 1024, env: process.env },
      (err, stdout, stderr) => {
        const code = err ? (typeof err.code === "number" ? err.code : 1) : 0;
        if (code !== 0 && code !== 2) {
          const detail = (stderr || (err && err.message) || "unknown error").trim();
          reject(new Error(`kaaval-audit failed (exit ${code}): ${detail}`));
          return;
        }
        if (options.json) {
          try {
            const report = JSON.parse(stdout);
            resolve({ exitCode: code, report, raw: stdout });
          } catch (parseErr) {
            reject(new Error(`failed parsing kaaval-audit JSON: ${parseErr.message}`));
          }
          return;
        }
        resolve({ exitCode: code, report: null, raw: stdout });
      }
    );
  });
}

module.exports = {
  MCP_CONFIG_CANDIDATES,
  parseCallChain,
  buildAuditArgs,
  mapFindingsToDiagnostics,
  auditMcpConfigText,
  auditWorkspaceMcpConfigs,
  runKaavalAudit,
};

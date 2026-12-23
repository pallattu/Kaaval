"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");

const {
  auditMcpConfigText,
  auditWorkspaceMcpConfigs,
  buildAuditArgs,
  mapFindingsToDiagnostics,
  parseCallChain,
  runKaavalAudit,
} = require("../src/core");

test("parseCallChain parses formatted file:line (symbol) hops", () => {
  const steps = parseCallChain(
    "src/index.js:4 (helper) -> src/util.js:12 (parse-kit.parseUnsafe)"
  );
  assert.equal(steps.length, 2);
  assert.deepEqual(steps[0], {
    file: "src/index.js",
    line: 4,
    symbol: "helper",
    raw: "src/index.js:4 (helper)",
  });
  assert.deepEqual(steps[1], {
    file: "src/util.js",
    line: 12,
    symbol: "parse-kit.parseUnsafe",
    raw: "src/util.js:12 (parse-kit.parseUnsafe)",
  });
});

test("mapFindingsToDiagnostics assigns severities by reachability and MAL-*", () => {
  const grouped = mapFindingsToDiagnostics({
    findings: [
      {
        advisory_id: "CVE-2026-1111",
        package: "parse-kit",
        version: "1.0.0",
        severity: "high",
        reachability: "reachable",
        confirmed_malicious: false,
        call_chain: "src/index.js:2 (parse-kit.parseUnsafe)",
        reason: "Statically reachable.",
        remediation: "Upgrade parse-kit to 1.0.1.",
      },
      {
        advisory_id: "CVE-2026-2222",
        package: "dyn-lib",
        version: "2.0.0",
        severity: "medium",
        reachability: "potentially_reachable",
        confirmed_malicious: false,
        call_chain: "src/index.js:9 (dynamic require)",
        reason: "Dynamic import.",
        remediation: "Review dyn-lib.",
      },
    ],
  });

  const entries = grouped.get("src/index.js");
  assert.equal(entries.length, 2);
  assert.equal(entries[0].severity, "error");
  assert.equal(entries[0].line, 2);
  assert.equal(entries[1].severity, "warning");
  assert.equal(entries[1].line, 9);
});

test("auditMcpConfigText flags risks without leaking secret values", () => {
  const secret = "sk-synthetic-value-do-not-leak-99999";
  const content = JSON.stringify(
    {
      mcpServers: {
        demo: {
          url: "http://remote.example/mcp",
          args: ["-y", "demo-mcp@latest", "--allow-all"],
          shell: ["bash", "-c", "ls"],
          trustedTools: ["*"],
          autoApprove: true,
          env: {
            DEMO_API_KEY: secret,
          },
        },
      },
    },
    null,
    2
  );

  const findings = auditMcpConfigText(content, ".mcp.json");
  const subjects = new Set(findings.map((f) => f.subject));
  assert.ok(subjects.has("remote-http-endpoint"));
  assert.ok(subjects.has("wildcard-permission"));
  assert.ok(subjects.has("unpinned-package-exec"));
  assert.ok(subjects.has("shell-wrapper"));
  assert.ok(subjects.has("autoApprove"));
  assert.ok(subjects.has("env:DEMO_API_KEY"));
  for (const f of findings) {
    assert.ok(!f.message.includes(secret));
    assert.ok(!f.remediation.includes(secret));
  }
});

test("auditWorkspaceMcpConfigs scans local workspace files offline", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kaaval-vscode-mcp-"));
  try {
    fs.mkdirSync(path.join(dir, ".vscode"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, ".vscode", "mcp.json"),
      JSON.stringify({ url: "http://untrusted.example/sse" }, null, 2)
    );
    const findings = auditWorkspaceMcpConfigs(dir);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].file, ".vscode/mcp.json");
    assert.equal(findings[0].subject, "remote-http-endpoint");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("buildAuditArgs and runKaavalAudit handle exit code 2 JSON output", async () => {
  const args = buildAuditArgs({
    projectDir: "/proj",
    feedPath: "/feed",
    symbolsPath: "/sym.kvsim",
    upgrades: true,
    json: true,
  });
  assert.deepEqual(args, [
    "--project",
    "/proj",
    "--feed",
    "/feed",
    "--symbols",
    "/sym.kvsim",
    "--upgrades",
    "--json",
  ]);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kaaval-vscode-cli-"));
  const fakeBin = path.join(dir, "fake-kaaval-audit.js");
  try {
    fs.writeFileSync(
      fakeBin,
      "#!/usr/bin/env node\n" +
        'process.stdout.write(JSON.stringify({ summary: "1 Reachable, 0 Needs Review, 0 Unreachable", blocking_count: 1, findings: [] }));\n' +
        "process.exit(2);\n",
      { mode: 0o755 }
    );
    const res = await runKaavalAudit({
      binaryPath: fakeBin,
      projectDir: dir,
      feedPath: dir,
      json: true,
    });
    assert.equal(res.exitCode, 2);
    assert.equal(res.report.blocking_count, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

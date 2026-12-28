import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { routeRequest } from "../src/router.js";
import {
  auditLogInput,
  generateLogFixtures,
  getSampleLogAudit,
  redactLogArtifact,
  validateLogInput,
} from "../src/logEngine.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Deterministic engine checks
const traceAudit = getSampleLogAudit("llm_trace_secret_leak");
assert.equal(traceAudit.verdict, "BLOCK");
assert.equal(traceAudit.kind, "logs");
assert.ok(traceAudit.findings.some((f) => f.ruleId === "LG-01"));
assert.ok(traceAudit.findings.some((f) => f.ruleId === "LG-02"));
assert.ok(traceAudit.findings.some((f) => f.ruleId === "LG-04"));
assert.ok(traceAudit.findings.some((f) => f.ruleId === "LG-05"));
assert.ok(traceAudit.findings.some((f) => f.ruleId === "LG-08"));

const ansiAudit = getSampleLogAudit("ansi_log_forging");
assert.equal(ansiAudit.verdict, "BLOCK");
assert.ok(ansiAudit.findings.some((f) => f.ruleId === "LG-03"));
assert.ok(ansiAudit.findings.some((f) => f.ruleId === "LG-06"));

const otelAudit = getSampleLogAudit("unsafe_otel_sentry");
assert.equal(otelAudit.verdict, "BLOCK");
assert.equal(otelAudit.kind, "otel");
assert.ok(otelAudit.findings.some((f) => f.ruleId === "LG-09"));
assert.ok(otelAudit.findings.some((f) => f.ruleId === "LG-10"));

const cleanAudit = getSampleLogAudit("clean_redacted_pipeline");
assert.equal(cleanAudit.verdict, "ALLOW");
assert.equal(cleanAudit.riskScore, 0);
assert.equal(cleanAudit.readinessScore, 100);

const rTrace = redactLogArtifact({
  content: '{"authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signatureVal123","apiKey":"sk-live-9876543210abcdef1234567890"}',
  filename: "agent-trace.log",
});
assert.ok(!rTrace.redactedContent.includes("sk-live-"));
assert.ok(!rTrace.redactedContent.includes("eyJhbGci"));
assert.equal(rTrace.postAudit.verdict, "ALLOW");

const rOtel = redactLogArtifact({
  content: JSON.stringify({ sentry: { sendDefaultPii: true }, otel: { metrics: { labels: ["user_id"] } } }),
  filename: "otel-sentry.json",
});
assert.ok(rOtel.redactedContent.includes('"sendDefaultPii": false'));
assert.equal(rOtel.postAudit.verdict, "ALLOW");

const fixtures = generateLogFixtures({ scenario: "all" });
assert.equal(fixtures.fixturesCount, 4);

assert.ok(validateLogInput({ url: "http://169.254.169.254/latest/meta-data" }));
assert.ok(validateLogInput({ repo: "http://127.0.0.1/a/b" }));
assert.equal(validateLogInput({ repo: "gewenbo01-debug/logguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt verification
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "e".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const arbReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x000000000000000000000000240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19000000).toString(16).padStart(64, "0"),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: arbReceipt, chainKey: "arbitrum" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

try {
  const getPaths = [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/log",
    "/api/sample/otel",
    "/api/sample/redact",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg?scenario=llm_trace_secret_leak",
    "/report?scenario=llm_trace_secret_leak",
    "/guides/stop-bearer-tokens-and-api-keys-in-llm-traces",
  ];
  for (const p of getPaths) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const h = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(h.status, 200, `HEAD ${p} failed`);
  }

  for (const paid of ["/api/logs/audit-logs", "/api/logs/audit-otel", "/api/logs/redact"]) {
    const r = await fetch(`${base}${paid}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Bearer abcdef1234567890" }),
    });
    assert.equal(r.status, 402, `POST ${paid} should return 402`);
    assert.ok(r.headers.get("payment-required"), `POST ${paid} missing PAYMENT-REQUIRED`);
  }

  const fRes = await fetch(`${base}/api/logs/fixtures`);
  assert.equal(fRes.status, 402);
  assert.ok(fRes.headers.get("payment-required"));

  const mcpInit = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
  });
  assert.equal(mcpInit.status, 200);
  const initJson = await mcpInit.json();
  assert.equal(initJson.result.serverInfo.name, "io.github.gewenbo01-debug/logguard-x402");

  const mcpTools = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  });
  const toolsJson = await mcpTools.json();
  assert.equal(toolsJson.result.tools.length, 4);
  assert.ok(toolsJson.result.tools.every((t) => t.annotations?.readOnlyHint === true));
} finally {
  server.close();
}

// 4. CLI stdio & sample smoke
const cliSample = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit-logs", "--sample"], { encoding: "utf8" });
assert.equal(cliSample.status, 0);
assert.equal(JSON.parse(cliSample.stdout).verdict, "BLOCK");

const stdioRun = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(stdioRun.status, 0);
assert.equal(JSON.parse(stdioRun.stdout.trim()).result.tools.length, 4);

console.log("LogGuard x402 verification passed (all suites green).");

#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditLogInput,
  generateLogFixtures,
  getSampleLogAudit,
  getSampleRedactPlan,
  redactLogArtifact,
} from "../src/logEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit-logs")) {
  const target = getArg("--audit-logs");
  const scenario = getArg("--scenario", "llm_trace_secret_leak");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleLogAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditLogInput({ content: text, filename: path.basename(target), kind: "logs" });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--audit-otel")) {
  const target = getArg("--audit-otel");
  const scenario = getArg("--scenario", "unsafe_otel_sentry");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleLogAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditLogInput({ content: text, filename: path.basename(target), kind: "otel" });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    const low = name.toLowerCase();
    if (!/\.(log|txt|json|ya?ml|ts|js)$/.test(low)) continue;
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) continue;
    if (!/(otel|sentry|pino|winston|trace|log|collector)/i.test(low)) continue;
    const txt = fs.readFileSync(full, "utf8");
    results.push(auditLogInput({ content: txt, filename: name }));
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--redact")) {
  const target = getArg("--redact");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleRedactPlan("llm_trace_secret_leak"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(redactLogArtifact({ content: text, filename: path.basename(target) }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateLogFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`LogGuard x402 CLI (https://logguard.psyverse.fun)
Usage:
  logguard-x402 --stdio
  logguard-x402 --audit-logs <trace.log>
  logguard-x402 --audit-logs --sample [--scenario llm_trace_secret_leak|ansi_log_forging]
  logguard-x402 --audit-otel <otel-sentry.json|otel-collector.yaml>
  logguard-x402 --scan-dir .
  logguard-x402 --redact <trace.log|otel-sentry.json>
  logguard-x402 --fixtures [all|llm_trace_secret_leak|ansi_log_forging|unsafe_otel_sentry]`);
}

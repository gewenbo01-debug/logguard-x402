import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditLiveLogUrl,
  auditLogInput,
  getSampleLogAudit,
  getSampleRedactPlan,
  redactLogArtifact,
  validateLogInput,
} from "./logEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_telemetry_logs",
    description:
      "Deterministic observability & LLM trace firewall: catches leaked Bearer/JWT tokens, sk-/AKIA/ghp_ keys, Luhn credit cards, SSNs, CRLF forging & ANSI/OSC-8 escapes.",
    annotations: {
      title: "Telemetry & LLM Trace Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw or JSON log lines / LLM trace payload" },
        filename: { type: "string", description: "Filename (e.g. agent-trace.log)" },
        sample: { type: "boolean", description: "Return calibrated LLM trace secret/PII/CRLF leak audit sample" },
      },
    },
  },
  {
    name: "audit_otel_pipeline",
    description:
      "Scan OpenTelemetry Collector, Sentry, or Pino/Winston configs or a public https:// config URL for sendDefaultPii:true, authorization header logging, missing redact processors & high-cardinality metric labels.",
    annotations: {
      title: "OTel & Sentry Pipeline Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw OTel Collector YAML/JSON or Sentry/Pino config" },
        url: { type: "string", format: "uri", description: "Optional public https:// config URL to fetch safely and audit" },
        filename: { type: "string", description: "Filename (e.g. otel-sentry.json, otel-collector.yaml)" },
        sample: { type: "boolean", description: "Return calibrated unsafe OTel/Sentry config audit sample" },
      },
    },
  },
  {
    name: "redact_telemetry_payload",
    description:
      "Scrub leaked API keys, Bearer/JWTs, Luhn credit cards, SSNs, CRLF & ANSI escapes from logs or emit a hardened OTel/Sentry/Pino redaction config.",
    annotations: {
      title: "Deterministic Log Redactor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw log trace or OTel/Sentry config to redact" },
        filename: { type: "string", description: "Filename (default agent-trace.log)" },
        sample: { type: "boolean", description: "Return calibrated log redaction plan sample" },
      },
    },
  },
  {
    name: "get_logguard_health",
    description: "Check LogGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "LogGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_logguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
                rules: 10,
                pricingUsd: { auditLogs: 0.002, auditOtel: 0.002, redact: 0.003, fixtures: 0.002 },
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_telemetry_logs") {
      if (!args.sample && !args.content) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content or set sample=true." }],
        });
      }
      const validationErr = args.content ? validateLogInput({ content: args.content }) : null;
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/logs/audit-logs",
        amountAtomic: PRICING.auditLogsAtomic,
        description: "Observability & LLM Trace Secret/PII/Injection Audit",
        runner: async () =>
          args.sample
            ? getSampleLogAudit("llm_trace_secret_leak")
            : auditLogInput({ content: args.content, filename: args.filename || "agent-trace.log", kind: "logs" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_otel_pipeline") {
      if (!args.sample && !args.content && !args.url) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content, url, or set sample=true." }],
        });
      }
      const validationErr = validateLogInput({
        ...(args.content !== undefined ? { content: args.content } : {}),
        ...(args.url !== undefined ? { url: args.url } : {}),
      });
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/logs/audit-otel",
        amountAtomic: PRICING.auditOtelAtomic,
        description: "OpenTelemetry, Sentry & Pino Redaction Config Audit",
        runner: async () => {
          if (args.url) return auditLiveLogUrl(args.url);
          if (args.sample) return getSampleLogAudit("unsafe_otel_sentry");
          return auditLogInput({
            content: args.content,
            filename: args.filename || "otel-sentry.json",
            kind: "otel",
          });
        },
      });
      return jsonRpcResult(id, res);
    }

    if (name === "redact_telemetry_payload") {
      if (!args.sample && !args.content) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content or set sample=true." }],
        });
      }
      const validationErr = args.content ? validateLogInput({ content: args.content }) : null;
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/logs/redact",
        amountAtomic: PRICING.redactAtomic,
        description: "Deterministic Log Redaction & OTel Hardening",
        runner: async () =>
          args.sample
            ? getSampleRedactPlan("llm_trace_secret_leak")
            : redactLogArtifact({ content: args.content, filename: args.filename || "agent-trace.log" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}

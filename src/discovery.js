import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  LOGGUARD_GUIDES,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { generateLogFixtures, getSampleLogAudit, getSampleRedactPlan } from "./logEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/logs/audit-logs`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic observability & LLM trace firewall: catches leaked Bearer/JWT tokens, sk-/AKIA/ghp_ keys, Luhn credit cards, SSNs, CRLF forging & ANSI/OSC-8 escapes ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditLogsAtomic,
        "Observability & LLM Trace Secret/PII/Injection Audit ($0.002 Base USDC)",
        `${baseUrl}/api/logs/audit-logs`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/logs/audit-otel`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic OTel Collector, Sentry & Pino/Winston config firewall: catches sendDefaultPii:true, authorization captureHeaders, missing redact processors & high-cardinality metric labels ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditOtelAtomic,
        "OpenTelemetry, Sentry & Pino Redaction Config Audit ($0.002 Base USDC)",
        `${baseUrl}/api/logs/audit-otel`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/logs/redact`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Auto-scrub leaked secrets, Luhn cards, PII, CRLF & ANSI escapes from logs or emit a hardened redacted OTel/Sentry/Pino pipeline config in <5ms ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.redactAtomic,
        "Deterministic Log Redaction & OTel Hardening ($0.003 Base USDC)",
        `${baseUrl}/api/logs/redact`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/logs/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 4 calibrated LLM trace secret leak, ANSI OSC-8 phishing, unsafe OTel/Sentry & hardened baseline chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated Telemetry Leak & Injection Chaos Fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/logs/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic Observability, OTel & LLM Trace PII/Secret Redaction Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/log`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Observability, OpenTelemetry & LLM trace PII/secret redaction and log injection firewall catching Bearer/JWTs, API keys, Luhn cards, CRLF forging & ANSI escapes via x402 ($0.002), Streamable HTTP MCP & CLI.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/logs/audit-logs", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditLogsAtomic },
        { path: "/api/logs/audit-otel", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditOtelAtomic },
        { path: "/api/logs/redact", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.redactAtomic },
        { path: "/api/logs/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleLog = getSampleLogAudit("llm_trace_secret_leak");
  const sampleOtel = getSampleLogAudit("unsafe_otel_sentry");
  const sampleRedact = getSampleRedactPlan("llm_trace_secret_leak");
  const sampleFixtures = generateLogFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic Observability, OpenTelemetry & LLM Trace PII/Secret Redaction & Log Injection Firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/log, /api/sample/otel, /api/sample/redact, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 LogGuard Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/log": {
        get: {
          operationId: "getSampleLogAudit",
          summary: "Free calibrated LLM trace secret/PII/CRLF leak audit sample",
          security: [],
          responses: { "200": { description: "Deterministic log audit JSON" } },
        },
      },
      "/api/sample/otel": {
        get: {
          operationId: "getSampleOtelAudit",
          summary: "Free calibrated OTel/Sentry PII & cardinality config audit sample",
          security: [],
          responses: { "200": { description: "Deterministic OTel config audit JSON" } },
        },
      },
      "/api/sample/redact": {
        get: {
          operationId: "getSampleLogRedact",
          summary: "Free calibrated log redaction & sanitization preview",
          security: [],
          responses: { "200": { description: "Redacted log plan JSON" } },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleLogFixtures",
          summary: "Free calibrated telemetry leak & injection chaos fixtures",
          security: [],
          responses: { "200": { description: "Chaos fixtures JSON" } },
        },
      },
      "/api/logs/audit-logs": {
        post: {
          operationId: "auditLogs",
          summary: "Audit raw/JSON logs & LLM traces for leaked keys, JWTs, cards, CRLF & ANSI escapes ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.002",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    repo: { type: "string" },
                  },
                },
                example: {
                  content: '{"authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"}',
                  filename: "agent-trace.log",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic log audit JSON",
              content: { "application/json": { example: sampleLog } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/logs/audit-otel": {
        post: {
          operationId: "auditOtelConfig",
          summary: "Audit OTel Collector, Sentry, or Pino config for PII capture & high-cardinality labels ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.002",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    content: { type: "string" },
                    url: { type: "string" },
                    filename: { type: "string" },
                  },
                },
                example: {
                  content: '{"sentry":{"sendDefaultPii":true}}',
                  filename: "otel-sentry.json",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic OTel config audit JSON",
              content: { "application/json": { example: sampleOtel } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/logs/redact": {
        post: {
          operationId: "redactLogs",
          summary: "Scrub secrets, Luhn cards, PII, CRLF & ANSI escapes or emit hardened OTel config ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.003",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                  },
                },
                example: {
                  content: '{"openaiKey":"sk-live-9876543210abcdef1234567890"}',
                  filename: "agent-trace.log",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Redacted telemetry output JSON",
              content: { "application/json": { example: sampleRedact } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/logs/fixtures": {
        get: {
          operationId: "getLogFixtures",
          summary: "Generate calibrated telemetry leak & injection chaos fixtures ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.002",
            currency: "USDC",
            network: "eip155:8453",
          },
          responses: {
            "200": {
              description: "Telemetry leak & injection chaos fixtures JSON",
              content: { "application/json": { example: sampleFixtures } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic sub-5ms Observability, OpenTelemetry & LLM Trace PII/Secret Redaction & Log Injection Firewall (Base USDC x402 + Streamable HTTP MCP + Zero-Network CLI).

- Live Web: ${baseUrl}/
- Remote MCP: ${baseUrl}/mcp
- x402 Discovery: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1: ${baseUrl}/openapi.json
- GitHub: ${GITHUB_REPO_URL}
- CLI: npx -y github:gewenbo01-debug/logguard-x402 --audit-logs --sample

## Free Endpoints
- GET ${baseUrl}/api/health
- GET ${baseUrl}/api/sample/log
- GET ${baseUrl}/api/sample/otel
- GET ${baseUrl}/api/sample/redact
- GET ${baseUrl}/api/sample/fixtures
- GET ${baseUrl}/api/sample-kit

## Paid x402 Endpoints (Base USDC eip155:8453 -> ${PAY_TO_ADDRESS})
- POST ${baseUrl}/api/logs/audit-logs ($0.002)
- POST ${baseUrl}/api/logs/audit-otel ($0.002)
- POST ${baseUrl}/api/logs/redact ($0.003)
- GET ${baseUrl}/api/logs/fixtures ($0.002)

## Guides
${LOGGUARD_GUIDES.map((g) => `- ${baseUrl}/guides/${g.slug}: ${g.title}`).join("\n")}
`;
}

export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/logguard-x402";
export const SERVICE_NAME = "LogGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://logguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/logguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/logguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/logguard-x402/badges/score.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "logguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditLogsUsd: 0.002,
  auditLogsAtomic: "2000",
  auditOtelUsd: 0.002,
  auditOtelAtomic: "2000",
  redactUsd: 0.003,
  redactAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "logs", scenario: "llm_trace_secret_leak", label: "LLM Trace Leaking Bearer JWT, sk-live Key, Card PAN & CRLF Injection (BLOCK)" },
  { mode: "logs", scenario: "ansi_log_forging", label: "Agent Stdout OSC-8 Terminal Phishing + postgres:// Credential URI (BLOCK)" },
  { mode: "otel", scenario: "unsafe_otel_sentry", label: "OTel Collector + Sentry sendDefaultPii:true & High-Cardinality Metric Labels (BLOCK)" },
  { mode: "otel", scenario: "clean_redacted_pipeline", label: "Redacted OTel + Pino Scrubbing Pipeline Baseline (ALLOW)" },
  { mode: "redact", scenario: "llm_trace_secret_leak", label: "Auto-Redact & Sanitize Leaked LLM Trace Payload" },
  { mode: "fixtures", scenario: "all", label: "Generate All 4 Telemetry Leak & Injection Chaos Fixtures" },
];

export const LOGGUARD_GUIDES = [
  {
    slug: "stop-bearer-tokens-and-api-keys-in-llm-traces",
    title: "Stop Bearer Tokens, JWTs & API Keys from Leaking into LLM Traces & Logs",
    description:
      "Deterministic pre-ingestion redaction catching Authorization headers, OpenAI/Anthropic sk- keys, GitHub PATs, AWS AKIA keys, and JWTs before Datadog, Langfuse, or Sentry ingest.",
    summary:
      "Logging raw HTTP headers or tool payloads during agent retries pushes Bearer JWTs, sk- API keys, and postgres:// passwords straight into third-party log buckets.",
    competitor: "Manual regex grep after breach",
    competitorRule:
      "Post-incident log searches only detect leaked tokens after secrets are replicated across backups, vendor SIEMs, and contractor dashboards.",
    pitfalls: [
      "Serializing full axios/fetch request headers including Authorization: Bearer and x-api-key into error logs.",
      "Dumping unredacted tool environment contexts or database DSNs like postgres://user:pass@host during retries.",
      "Allowing Sentry sendDefaultPii: true or unmasked Pino/Winston serializers in production workers.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic pre-ingest scan & redaction", "Minutes-to-hours batch SIEM alert"],
      ["Secret & PII Coverage", "Bearer/JWT, API keys, DSNs, Luhn cards, SSN, CRLF, ANSI", "Single keyword grep"],
      ["Pricing", "$0.002 Base USDC per call or $19 MIT kit", "$400+/mo enterprise DLP proxy"],
    ],
    faqs: [
      {
        q: "Does LogGuard catch JWTs and database connection strings inside JSON log lines?",
        a: "Yes. LogGuard scans nested JSON attributes, raw stdout lines, and OTel span events for eyJ JWTs, Bearer tokens, PEM private keys, and credentialed postgres/mongodb/redis URIs.",
      },
      {
        q: "Can I run LogGuard offline in CI/CD before deploying logging configs?",
        a: "Yes. Run npx -y github:gewenbo01-debug/logguard-x402 --scan-dir . with zero external network calls.",
      },
    ],
  },
  {
    slug: "prevent-crlf-log-forging-and-ansi-terminal-escapes",
    title: "Prevent CRLF Log Forging & ANSI/OSC-8 Terminal Phishing in AI Agent Logs",
    description:
      "Block untrusted prompt outputs injecting forged newline audit lines and hidden ANSI terminal escape sequences into operator consoles and SIEM streams.",
    summary:
      "Unsanitized user or web-scraped strings logged by AI agents can inject fake \\nINFO: Admin login succeeded entries or weaponized OSC-8 hyperlinks into operator terminals.",
    competitor: "Plain JSON.stringify console wrappers",
    competitorRule:
      "Raw string interpolation and unescaped terminal formatters render ESC[ and OSC-8 sequences directly in developer and CI runner terminals.",
    pitfalls: [
      "Interpolating raw tool inputs or web page titles directly into single-line syslog or stdout strings.",
      "Printing untrusted ANSI escape codes (\\x1b[ or \\x1b]8;;) to GitHub Actions or local CLI logs.",
      "Missing newline normalization before writing security audit events to SIEM collectors.",
    ],
    rows: [
      ["Injection Rules", "Detects CRLF log forging, ANSI CSI/OSC-8 escapes & control chars", "Not checked"],
      ["Auto-Sanitization", "POST /api/logs/redact strips escapes & masks secrets in <5ms", "Manual log parser patches"],
      ["Integration", "Streamable HTTP /mcp, x402 REST & offline CLI", "SaaS-only log forwarder"],
    ],
    faqs: [
      {
        q: "What happens when LogGuard redacts an ANSI or CRLF injection payload?",
        a: "POST /api/logs/redact replaces ANSI/OSC escape sequences with [ANSI_STRIPPED], collapses forged newlines, and masks secrets so the output passes audit with ALLOW.",
      },
      {
        q: "Does LogGuard preserve normal timestamped JSON log structure?",
        a: "Yes. Safe structured fields, trace statuses, and non-sensitive operational messages remain intact.",
      },
    ],
  },
  {
    slug: "harden-opentelemetry-sentry-and-pino-pii-redaction",
    title: "Harden OpenTelemetry Collector, Sentry & Pino Pipelines for GDPR & SOC2",
    description:
      "Audit otel-collector.yaml, sentry.config, and Pino/Winston logger configs for sendDefaultPii:true, missing redact processors, and raw prompt dumps.",
    summary:
      "Default OpenTelemetry and error SDK setups capture cookies, IP addresses, request bodies, and full LLM system prompts unless explicit redaction processors are enforced.",
    competitor: "Default SDK init snippets",
    competitorRule:
      "Quickstart tutorials ship sendDefaultPii: true and capture-all span attributes without redact allowlists or bounded retention.",
    pitfalls: [
      "Leaving Sentry sendDefaultPii: true or OpenTelemetry HTTP header capture enabled in production.",
      "Omitting Pino redact paths or Winston formatters for password, authorization, and cookie fields.",
      "Dumping full messages[] LLM arrays into tracing spans without prompt truncation or PII masking.",
    ],
    rows: [
      ["Config Coverage", "OTel Collector YAML, Sentry, Pino, Winston & Langfuse spans", "Syntax validation only"],
      ["Compliance Fit", "Flags unredacted PII, cards, SSNs, cookies & prompt dumps", "No GDPR/SOC2 checks"],
      ["Pricing", "$0.002-$0.003 Base USDC or $19 MIT kit", "$350+/mo observability governance"],
    ],
    faqs: [
      {
        q: "Which observability frameworks can LogGuard audit?",
        a: "It audits OpenTelemetry Collector YAML/JSON, Sentry init configs, Pino/Winston logger configs, Prometheus label schemas, and raw JSON/text LLM trace logs.",
      },
      {
        q: "Does LogGuard retain my telemetry logs or OTel configs?",
        a: "No. Every audit and redaction runs statelessly in memory in under 5ms with zero payload storage.",
      },
    ],
  },
  {
    slug: "stop-luhn-credit-cards-ssn-and-email-pii-in-logs",
    title: "Catch Luhn Credit Cards, SSNs & Customer PII Before Telemetry Ingestion",
    description:
      "Zero-dependency Luhn credit card validator, SSN detector, and PII scrubber stopping PCI-DSS and GDPR violations inside agent and webhook logs.",
    summary:
      "One webhook payload logged verbatim during checkout debugging exposes customer PAN card numbers, emails, and phones across immutable log archives.",
    competitor: "Naive digit regexes without Luhn check",
    competitorRule:
      "Plain 16-digit regexes flood teams with false positives on order IDs and timestamps, while missing real Luhn-valid Visa/Mastercard numbers.",
    pitfalls: [
      "Logging raw Stripe/checkout webhook payloads before stripping card, email, and phone fields.",
      "Using naive \\d{16} patterns that break on Unix nanosecond timestamps and request IDs.",
      "Forgetting to redact sensitive nested JSON keys like refresh_token and set-cookie.",
    ],
    rows: [
      ["Card Detection", "Luhn-verified PAN matching eliminates numeric false positives", "Noisy digit regex"],
      ["PII Scrubbing", "Masks cards, SSNs, emails, phones & sensitive JSON keys", "Manual field stripping"],
      ["Speed", "< 5ms per payload", "Async post-ingest batch job"],
    ],
    faqs: [
      {
        q: "How does LogGuard reduce false positives on 16-digit IDs?",
        a: "LogGuard runs an actual Luhn checksum on candidate payment card sequences before raising a CRITICAL PCI finding.",
      },
      {
        q: "Can I embed a verified LogGuard status badge in my repository?",
        a: "Yes. Every scenario exposes a shareable /report page and live SVG /badge.svg.",
      },
    ],
  },
  {
    slug: "eliminate-high-cardinality-otel-metric-bill-bombs",
    title: "Stop High-Cardinality OTel & Prometheus Metric Labels Before Cost Spikes",
    description:
      "Detect unbounded user_id, trace_id, UUID, and raw query-string labels inside observability configs before custom metric bills explode.",
    summary:
      "Attaching user_id, session_id, or raw URLs with query strings as Prometheus/OTel metric labels turns 10 metrics into 10 million billable time series.",
    competitor: "Month-end cloud observability invoices",
    competitorRule:
      "Cloud metric vendors happily ingest unbounded label cardinality and only notify teams when monthly overage bills arrive.",
    pitfalls: [
      "Adding user_id, request_id, email, or trace_id into Prometheus or OTel metric attributes.",
      "Recording unnormalized HTTP paths with query tokens instead of route templates.",
      "Missing OTel tail sampling or metric attribute drop processors in collector configs.",
    ],
    rows: [
      ["Cardinality Check", "Flags user_id, trace_id, UUID & query-string metric labels", "None until invoice"],
      ["Self-Host Option", "6-file MIT kit ($19) or All-97-Kit Bundle ($59)", "Recurring SaaS seat fees"],
      ["MCP Support", "Streamable HTTP /mcp & offline --stdio mode", "No agent integration"],
    ],
    faqs: [
      {
        q: "Why does LogGuard flag user_id and trace_id on metrics?",
        a: "Unbounded per-request or per-user identifiers belong in sampled traces or logs—never in metric label dimensions where they multiply time-series storage costs.",
      },
      {
        q: "How do Claude Code, Cursor, or OpenClaw connect to LogGuard?",
        a: "Point remote MCP clients to https://logguard.psyverse.fun/mcp or run npx -y github:gewenbo01-debug/logguard-x402 --stdio locally.",
      },
    ],
  },
];

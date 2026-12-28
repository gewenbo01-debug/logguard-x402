export function buildSampleKitFiles() {
  return [
    {
      name: "README.md",
      content: `# LogGuard x402 — Free Sample Kit (2-File Preview)

Full 6-file MIT kit ($19 once, or $59 All-97-Kit Bundle at https://sovereign-ai.psyverse.fun):
- logEngine.js (10-rule deterministic secret, JWT, Luhn card, CRLF, ANSI & OTel cardinality firewall)
- telemetry-redact-middleware.ts (Zero-dep pre-ingest logger & LLM trace redaction wrapper)
- hardened-otel-collector.yaml (Strict OTel redaction processor, blocked patterns & low-cardinality metrics)
- logguard-hook.sh (Zero-network CI/pre-commit log & OTel config scanner)
- ci-logguard-gate.yml (GitHub Actions zero-network observability gate)
- README.md (Deployment & MCP integration guide)
`,
    },
    {
      name: "redact-preview.ts",
      content: `const SECRET_RE = /(Bearer\\s+[A-Za-z0-9._~+/-]{16,}|sk-(?:live-|proj-|ant-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})/gi;

export function scrubTelemetryLine(line: string): string {
  return String(line || "")
    .replace(/[\\u001b\\u009b]\\]8;;[^\\u0007\\u001b]*(?:\\u0007|\\u001b\\\\)/g, "")
    .replace(SECRET_RE, "[REDACTED_SECRET]");
}
`,
    },
  ];
}

export function buildLogGuardKitFiles() {
  return [
    {
      name: "logEngine.js",
      content: `// Standalone 10-rule LogGuard engine: https://github.com/gewenbo01-debug/logguard-x402
export { auditLogInput, redactLogArtifact, validateLogInput, LOGGUARD_RULES } from "./src/logEngine.js";
`,
    },
    {
      name: "telemetry-redact-middleware.ts",
      content: `const API_KEY_RE = /(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-(?:live-|proj-|ant-)?[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{8,})/g;

export function redactTelemetryLine(input: string): string {
  return String(input || "")
    .replace(/[\\u001b\\u009b][\\[()#;?]*(?:[0-9]{1,4}(?:;[0-9]{0,4})*)?[0-9A-ORZcf-nqry=><~]/g, "[ANSI_STRIPPED]")
    .replace(/\\r\\n|\\n/g, " ")
    .replace(/Bearer\\s+[A-Za-z0-9._~+/-]{16,}/gi, "Bearer [REDACTED]")
    .replace(API_KEY_RE, "[REDACTED_TOKEN]");
}
`,
    },
    {
      name: "hardened-otel-collector.yaml",
      content: `processors:
  redaction:
    allow_all_keys: false
    allowed_keys:
      - service.name
      - http.route
      - http.status_code
    blocked_values:
      - "Bearer .*"
      - "sk-[A-Za-z0-9_-]{16,}"
      - "ghp_[A-Za-z0-9]{20,}"
      - "AKIA[0-9A-Z]{16}"
  attributes/drop_high_cardinality:
    actions:
      - key: user_id
        action: delete
      - key: trace_id
        action: delete
`,
    },
    {
      name: "logguard-hook.sh",
      content: `#!/usr/bin/env bash
set -euo pipefail
TARGET_DIR="\${1:-.}"
npx -y github:gewenbo01-debug/logguard-x402 --scan-dir "$TARGET_DIR"
`,
    },
    {
      name: "ci-logguard-gate.yml",
      content: `name: LogGuard Telemetry Redaction Gate
on: [push, pull_request]
jobs:
  logguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx -y github:gewenbo01-debug/logguard-x402 --scan-dir .
`,
    },
    {
      name: "README.md",
      content: `# LogGuard x402 Self-Hosted Kit (MIT)

## Quick Start
1. Wrap your logger/OTel exporter with \`telemetry-redact-middleware.ts\`.
2. Apply \`hardened-otel-collector.yaml\` to drop high-cardinality labels and block secret patterns.
3. Run \`npx -y github:gewenbo01-debug/logguard-x402 --stdio\` for local MCP.

Support & full 97-kit bundle: https://sovereign-ai.psyverse.fun
`,
    },
  ];
}

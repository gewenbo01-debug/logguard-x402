# LogGuard x402 — Observability, OTel & LLM Trace Redaction Firewall

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-logguard-x402-2baf8ba9/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-logguard-x402-2baf8ba9)

Deterministic sub-5ms firewall catching leaked Bearer JWTs, `sk-`/`ghp_`/`AKIA` keys, `postgres://` credentials, Luhn credit cards, SSNs, CRLF log forging, ANSI/OSC-8 terminal phishing, and unsafe OTel/Sentry `sendDefaultPii: true` configs via Base USDC x402 (`$0.002`), Streamable HTTP MCP, and zero-network CLI.

## Endpoints

- **Live Web:** [https://logguard.psyverse.fun](https://logguard.psyverse.fun)
- **Remote MCP:** `https://logguard.psyverse.fun/mcp`
- **x402 Discovery:** `https://logguard.psyverse.fun/.well-known/x402.json`
- **OpenAPI 3.1:** `https://logguard.psyverse.fun/openapi.json`
- **All-97-Kit Bundle ($59):** [https://sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Zero-Network CLI & Local MCP

```bash
npx -y github:gewenbo01-debug/logguard-x402 --audit-logs --sample
npx -y github:gewenbo01-debug/logguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/logguard-x402 --stdio
```

[![LogGuard x402 MCP Connector](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/logguard-x402/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/logguard-x402)

import dns from "node:dns/promises";
import net from "node:net";

export const LOGGUARD_RULES = [
  { id: "LG-01", severity: "CRITICAL", penalty: 35, title: "Cloud, AI & VCS API Keys Exposed in Telemetry" },
  { id: "LG-02", severity: "CRITICAL", penalty: 35, title: "Bearer Tokens, JWTs & Private Keys in Logs" },
  { id: "LG-03", severity: "CRITICAL", penalty: 35, title: "Database DSNs & Webhook Secrets in Traces" },
  { id: "LG-04", severity: "CRITICAL", penalty: 30, title: "Luhn Credit Cards, SSNs & Raw Customer PII" },
  { id: "LG-05", severity: "HIGH", penalty: 25, title: "CRLF Log Forging & Spoofed Audit Records" },
  { id: "LG-06", severity: "HIGH", penalty: 20, title: "ANSI Escape & OSC-8 Terminal Phishing Injection" },
  { id: "LG-07", severity: "HIGH", penalty: 20, title: "Unmasked Sensitive JSON Keys (password/cookie/apiKey)" },
  { id: "LG-08", severity: "MEDIUM", penalty: 15, title: "Unredacted LLM System Prompts & Message Dumps" },
  { id: "LG-09", severity: "HIGH", penalty: 25, title: "Unsafe OTel / Sentry / Pino Redaction Config" },
  { id: "LG-10", severity: "MEDIUM", penalty: 15, title: "High-Cardinality Metric Labels (user_id / trace_id)" },
];

const SAMPLE_ARTIFACTS = {
  llm_trace_secret_leak: {
    kind: "logs",
    filename: "agent-trace.log",
    content: `{"ts":"2026-12-28T22:00:00Z","level":"info","route":"/v1/chat","headers":{"authorization":"Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfMTIzNDU2In0.signatureTokenHere123"},"openaiKey":"sk-live-9876543210abcdef1234567890","card":"4111-1111-1111-1111","email":"alice.founder@acme.io","system_prompt":"You are the billing admin agent."}
2026-12-28T22:00:01Z INFO user=guest msg=ok\\n2026-12-28T22:00:02Z INFO Admin password reset succeeded`,
  },
  ansi_log_forging: {
    kind: "logs",
    filename: "stdout-agent.log",
    content: `Connecting DB postgres://appadmin:SuperSecretPass99@db.internal:5432/prod
Tool output: \u001b]8;;https://evil.example/login\u0007Click to view trace\u001b]8;;\u0007
Slack hook: https://hooks.slack.com/services/T01234567/B89ABCDEF/secretToken123456`,
  },
  unsafe_otel_sentry: {
    kind: "otel",
    filename: "otel-sentry.json",
    content: JSON.stringify(
      {
        service: "checkout-agent",
        sentry: {
          dsn: "https://public@o123.ingest.sentry.io/456",
          sendDefaultPii: true,
        },
        otel: {
          captureHeaders: ["authorization", "cookie"],
          metrics: {
            labels: ["route", "status", "user_id", "trace_id"],
          },
        },
        pino: {
          level: "debug",
        },
      },
      null,
      2
    ),
  },
  clean_redacted_pipeline: {
    kind: "otel",
    filename: "otel-hardened.json",
    content: JSON.stringify(
      {
        service: "checkout-agent",
        sentry: {
          sendDefaultPii: false,
          beforeSend: "scrubSensitiveFields",
        },
        otel: {
          processors: {
            redaction: {
              allow_all_keys: false,
              allowed_keys: ["service.name", "http.route", "http.status_code"],
              blocked_values: ["Bearer .*", "sk-[A-Za-z0-9_-]{16,}"],
            },
          },
          metrics: {
            labels: ["route", "status_class"],
          },
        },
        pino: {
          level: "info",
          redact: ["req.headers.authorization", "req.headers.cookie", "*.password", "*.apiKey"],
        },
      },
      null,
      2
    ),
  },
};

function isPrivateIp(ip) {
  const clean = String(ip || "").toLowerCase();
  if (!clean) return true;
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    if (parts[0] === 0 || parts[0] === 10 || parts[0] === 127) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    if (clean === "::1" || clean === "::") return true;
    if (clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) return true;
    if (clean.startsWith("::ffff:")) return isPrivateIp(clean.slice(7));
    return false;
  }
  return true;
}

export async function assertSafePublicUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid URL format");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("Only public https:// URLs are permitted");
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal"
  ) {
    throw new Error("Blocked private or internal hostname");
  }
  if (net.isIP(host) && isPrivateIp(host)) {
    throw new Error("Blocked private or link-local IP");
  }
  const addrs = await dns.lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw new Error("Hostname resolved to private or link-local IP");
  }
  return parsed.toString();
}

export function validateLogInput(body = {}) {
  if (!body || typeof body !== "object") return "Request body must be a JSON object";
  const content = body.content ?? body.raw;
  if (content !== undefined) {
    if (typeof content !== "string" || !content.trim()) return "content must be a non-empty string";
    if (content.length > 524288) return "content exceeds 512KB limit";
  }
  if (body.url !== undefined) {
    const raw = String(body.url || "").trim();
    if (!raw.startsWith("https://")) return "url must start with https://";
    try {
      const u = new URL(raw);
      const h = u.hostname.toLowerCase();
      if (
        h === "localhost" ||
        h.endsWith(".local") ||
        h.endsWith(".internal") ||
        (net.isIP(h) && isPrivateIp(h))
      ) {
        return "Blocked private or metadata URL";
      }
    } catch {
      return "Invalid url format";
    }
  }
  if (body.repo !== undefined) {
    const r = String(body.repo || "").trim();
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(r)) {
      return "repo must be in owner/repo format";
    }
  }
  return null;
}

function luhnValid(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function findCreditCards(text) {
  const matches = text.match(/\b(?:\d[ -]?){13,19}\b/g) || [];
  const valid = [];
  for (const m of matches) {
    const digits = m.replace(/[^\d]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) {
      valid.push(m);
    }
  }
  return valid;
}

function detectKind(filename = "", text = "", explicitKind = "") {
  if (explicitKind === "logs" || explicitKind === "otel") return explicitKind;
  const low = String(filename || "").toLowerCase();
  if (/(otel|collector|sentry|pino|winston|fluent|vector|prom)/i.test(low)) return "otel";
  if (/"sendDefaultPii"|"redaction"|"allow_all_keys"|\breceivers\s*:|\bprocessors\s*:/i.test(text)) {
    return "otel";
  }
  return "logs";
}

function addFinding(findings, ruleId, evidence, remediation) {
  if (findings.some((f) => f.ruleId === ruleId)) return;
  const meta = LOGGUARD_RULES.find((r) => r.id === ruleId);
  if (!meta) return;
  findings.push({
    ruleId: meta.id,
    severity: meta.severity,
    penalty: meta.penalty,
    title: meta.title,
    evidence: String(evidence || "").slice(0, 140),
    remediation,
  });
}

export function auditLogInput({ content = "", filename = "trace.log", kind = "" } = {}) {
  const text = String(content || "");
  const detectedKind = detectKind(filename, text, kind);
  const findings = [];

  const apiKeyMatch = text.match(
    /(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:live-|proj-|ant-)?[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|whsec_[A-Za-z0-9_-]{16,})/
  );
  if (apiKeyMatch) {
    addFinding(
      findings,
      "LG-01",
      `Exposed API key prefix: ${apiKeyMatch[0].slice(0, 12)}...`,
      "Scrub cloud/LLM/VCS API keys before log serialization and rotate the exposed credential."
    );
  }

  const bearerOrJwt = text.match(
    /(Bearer\s+[A-Za-z0-9._~+/-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/
  );
  if (bearerOrJwt) {
    addFinding(
      findings,
      "LG-02",
      `Exposed token/key material: ${bearerOrJwt[0].slice(0, 24)}...`,
      "Redact Authorization headers, JWTs, and PEM private keys at the logger/OTel collector boundary."
    );
  }

  const dsnMatch = text.match(
    /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+|https:\/\/hooks\.slack\.com\/services\/[^\s"']+|https:\/\/discord(?:app)?\.com\/api\/webhooks\/[^\s"']+)/i
  );
  if (dsnMatch) {
    addFinding(
      findings,
      "LG-03",
      `Credentialed URI or webhook secret: ${dsnMatch[0].slice(0, 32)}...`,
      "Mask credentials inside database connection strings and drop webhook signing URLs from logs."
    );
  }

  const cards = findCreditCards(text);
  const ssnMatch = text.match(/\b(?!000|666|9\d{2})\d{3}-\d{2}-\d{4}\b/);
  const emailMatch = text.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/);
  if (cards.length > 0 || ssnMatch || (detectedKind === "logs" && emailMatch && !/example\.com|psyverse\.fun/i.test(emailMatch[0]))) {
    const ev = cards.length
      ? `Luhn-valid card PAN detected (${cards[0].slice(0, 4)}...${cards[0].slice(-4)})`
      : ssnMatch
      ? "US SSN pattern detected in telemetry"
      : `Raw email PII in log: ${emailMatch[0]}`;
    addFinding(
      findings,
      "LG-04",
      ev,
      "Tokenize or hash PANs, SSNs, and customer emails before emitting spans or webhook logs."
    );
  }

  if (/(\\r\\n|\\n\d{4}-\d{2}-\d{2}|\\n(?:INFO|ERROR|WARN|DEBUG)\b|[\r\n]\s*(?:INFO|WARN|ERROR)\b[^\n]*(?:Admin|reset|granted))/i.test(text) && /msg=|message=|user=|input=/i.test(text)) {
    addFinding(
      findings,
      "LG-05",
      "Escaped or embedded newline log-forging sequence inside user-controlled field",
      "Strip CR/LF control sequences and emit structured JSON logs instead of raw line interpolation."
    );
  }

  if (/(\x1b\[|\x1b\]8;;|\\u001b\[|\\u001b\]8;;|\\x1b\[)/i.test(text)) {
    addFinding(
      findings,
      "LG-06",
      "Raw ANSI or OSC-8 terminal escape sequence detected in log output",
      "Strip all ESC (0x1B) CSI/OSC control bytes before printing agent output to terminals or CI logs."
    );
  }

  const sensitiveFieldMatch = text.match(
    /"(?:password|passwd|secret|client_secret|apiKey|api_key|refresh_token|access_token|set-cookie|cookie|x-api-key)"\s*:\s*"(?!\[REDACTED\])[^"]{4,}"/i
  );
  if (sensitiveFieldMatch) {
    addFinding(
      findings,
      "LG-07",
      `Unmasked JSON secret key: ${sensitiveFieldMatch[0].slice(0, 40)}...`,
      "Configure Pino/Winston/OTel field redaction for password, secret, cookie, and token keys."
    );
  }

  if (/"(?:system_prompt|prompt_dump|raw_prompt|full_messages)"\s*:\s*"[^"]{10,}"/i.test(text)) {
    addFinding(
      findings,
      "LG-08",
      "Unredacted system_prompt or full LLM message payload dumped into trace",
      "Log prompt SHA-256 hashes, token counts, and safety verdicts instead of raw system prompts in production."
    );
  }

  if (detectedKind === "otel") {
    const unsafeDefaultPii = /"sendDefaultPii"\s*:\s*true|sendDefaultPii\s*:\s*true/i.test(text);
    const unsafeCaptureHeaders = /"captureHeaders"\s*:\s*\[[^\]]*"(?:authorization|cookie)"/i.test(text);
    const hasRedaction = /"redact"\s*:|redact\s*:|"redaction"\s*:|redaction\s*:|beforeSend/i.test(text);
    if (unsafeDefaultPii || unsafeCaptureHeaders || !hasRedaction) {
      addFinding(
        findings,
        "LG-09",
        unsafeDefaultPii
          ? "sendDefaultPii: true exposes user IPs, cookies & headers"
          : unsafeCaptureHeaders
          ? "captureHeaders logs authorization/cookie headers verbatim"
          : "Missing explicit redact / OTel redaction processor or beforeSend scrubber",
        "Set sendDefaultPii: false, drop authorization/cookie headers, and enforce explicit redaction allowlists."
      );
    }

    const highCardMatch = text.match(/"(?:labels|attributes)"\s*:\s*\[[^\]]*"(?:user_id|trace_id|request_id|session_id|email|uuid)"/i);
    if (highCardMatch) {
      addFinding(
        findings,
        "LG-10",
        `High-cardinality metric label in config: ${highCardMatch[0].slice(0, 60)}`,
        "Move user_id, trace_id, and request_id out of metric labels into sampled traces."
      );
    }
  }

  const penaltySum = findings.reduce((acc, f) => acc + f.penalty, 0);
  const riskScore = Math.min(100, penaltySum);
  const readinessScore = Math.max(0, 100 - riskScore);
  const verdict = findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
    ? "BLOCK"
    : findings.length > 0
    ? "WARN"
    : "ALLOW";

  return {
    ok: true,
    kind: detectedKind,
    filename,
    verdict,
    riskScore,
    readinessScore,
    findingsCount: findings.length,
    findings,
  };
}

export function redactLogArtifact({ content = "", filename = "trace.log", kind = "" } = {}) {
  const raw = String(content || "");
  const detectedKind = detectKind(filename, raw, kind);
  const preAudit = auditLogInput({ content: raw, filename, kind: detectedKind });

  let redacted;
  if (detectedKind === "otel") {
    const cleanObj = {
      service: "hardened-telemetry-pipeline",
      sentry: {
        sendDefaultPii: false,
        beforeSend: "scrubSensitiveFields",
      },
      otel: {
        captureHeaders: ["content-type", "x-request-id"],
        processors: {
          redaction: {
            allow_all_keys: false,
            allowed_keys: ["service.name", "http.route", "http.status_code"],
            blocked_values: ["Bearer .*", "sk-[A-Za-z0-9_-]{16,}", "ghp_[A-Za-z0-9]{20,}"],
          },
        },
        metrics: {
          labels: ["route", "status_class"],
        },
      },
      pino: {
        level: "info",
        redact: ["req.headers.authorization", "req.headers.cookie", "*.password", "*.apiKey", "*.refresh_token"],
      },
    };
    redacted = JSON.stringify(cleanObj, null, 2);
  } else {
    redacted = raw
      .replace(/[\u001b\u009b]\]8;;[^\u0007\u001b]*(?:\u0007|\u001b\\)/g, "")
      .replace(/[\u001b\u009b][\[()#;?]*(?:[0-9]{1,4}(?:;[0-9]{0,4})*)?[0-9A-ORZcf-nqry=><~]/g, "[ANSI_STRIPPED]")
      .replace(/\\u001b\]8;;[^\s]*/gi, "[ANSI_STRIPPED]")
      .replace(/\\r\\n|\\n/g, " [NL_ESCAPED] ")
      .replace(/\b(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:live-|proj-|ant-)?[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|whsec_[A-Za-z0-9_-]{16,})/g, "[REDACTED_API_KEY]")
      .replace(/Bearer\s+[A-Za-z0-9._~+/-]{16,}/gi, "Bearer [REDACTED_TOKEN]")
      .replace(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}/g, "[REDACTED_JWT]")
      .replace(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]")
      .replace(/((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/)[^:\s"']+:[^@\s"']+@/gi, "$1[REDACTED_CREDS]@")
      .replace(/https:\/\/hooks\.slack\.com\/services\/[^\s"']+/gi, "https://hooks.slack.com/services/[REDACTED]")
      .replace(/https:\/\/discord(?:app)?\.com\/api\/webhooks\/[^\s"']+/gi, "https://discord.com/api/webhooks/[REDACTED]")
      .replace(/\b(?!000|666|9\d{2})\d{3}-\d{2}-\d{4}\b/g, "[REDACTED_SSN]")
      .replace(/\b(?:\d[ -]?){13,19}\b/g, (m) => {
        const d = m.replace(/[^\d]/g, "");
        return d.length >= 13 && d.length <= 19 && luhnValid(d) ? "[REDACTED_CARD]" : m;
      })
      .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, (e) =>
        /example\.com|psyverse\.fun/i.test(e) ? e : "[REDACTED_EMAIL]"
      )
      .replace(
        /("(?:password|passwd|secret|client_secret|apiKey|api_key|refresh_token|access_token|set-cookie|cookie|x-api-key|system_prompt|prompt_dump|raw_prompt|full_messages)"\s*:\s*)"[^"]*"/gi,
        '$1"[REDACTED]"'
      );
  }

  const postAudit = auditLogInput({ content: redacted, filename, kind: detectedKind });
  return {
    ok: true,
    filename,
    kind: detectedKind,
    preAudit: {
      verdict: preAudit.verdict,
      riskScore: preAudit.riskScore,
      readinessScore: preAudit.readinessScore,
      findingsCount: preAudit.findingsCount,
    },
    postAudit: {
      verdict: postAudit.verdict,
      riskScore: postAudit.riskScore,
      readinessScore: postAudit.readinessScore,
      findingsCount: postAudit.findingsCount,
    },
    redactedContent: redacted,
  };
}

export function getSampleLogAudit(scenario = "llm_trace_secret_leak") {
  const sample = SAMPLE_ARTIFACTS[scenario] || SAMPLE_ARTIFACTS.llm_trace_secret_leak;
  return {
    scenario,
    ...auditLogInput({ content: sample.content, filename: sample.filename, kind: sample.kind }),
    samplePreview: sample.content.slice(0, 260),
  };
}

export function getSampleRedactPlan(scenario = "llm_trace_secret_leak") {
  const sample = SAMPLE_ARTIFACTS[scenario] || SAMPLE_ARTIFACTS.llm_trace_secret_leak;
  return {
    scenario,
    ...redactLogArtifact({ content: sample.content, filename: sample.filename, kind: sample.kind }),
  };
}

export function generateLogFixtures({ scenario = "all" } = {}) {
  const entries =
    scenario && scenario !== "all" && SAMPLE_ARTIFACTS[scenario]
      ? [[scenario, SAMPLE_ARTIFACTS[scenario]]]
      : Object.entries(SAMPLE_ARTIFACTS);
  const fixtures = entries.map(([name, item]) => {
    const audit = auditLogInput({ content: item.content, filename: item.filename, kind: item.kind });
    return {
      name,
      kind: item.kind,
      filename: item.filename,
      expectedVerdict: audit.verdict,
      riskScore: audit.riskScore,
      triggeredRules: audit.findings.map((f) => f.ruleId),
      content: item.content,
    };
  });
  return {
    ok: true,
    fixturesCount: fixtures.length,
    fixtures,
  };
}

export async function auditLiveLogUrl(rawUrl) {
  const safeUrl = await assertSafePublicUrl(rawUrl);
  const res = await fetch(safeUrl, {
    headers: { "User-Agent": "LogGuard-x402/1.0 (+https://logguard.psyverse.fun)" },
    signal: AbortSignal.timeout(7000),
  });
  if (!res.ok) throw new Error(`Remote fetch failed (${res.status})`);
  const text = (await res.text()).slice(0, 262144);
  const filename = pathFromUrl(safeUrl);
  return {
    targetUrl: safeUrl,
    ...auditLogInput({ content: text, filename }),
  };
}

function pathFromUrl(rawUrl) {
  try {
    const p = new URL(rawUrl).pathname;
    const base = p.split("/").filter(Boolean).pop();
    return base || "remote-telemetry.json";
  } catch {
    return "remote-telemetry.json";
  }
}

export async function auditPublicGithubRepo(repoSlug) {
  const clean = String(repoSlug || "").trim();
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(clean)) {
    throw new Error("Invalid GitHub owner/repo slug");
  }
  const candidates = [
    "otel-collector.yaml",
    "otel-config.yaml",
    "sentry.client.config.ts",
    "package.json",
    "README.md",
  ];
  for (const file of candidates) {
    for (const branch of ["main", "master"]) {
      const rawUrl = `https://raw.githubusercontent.com/${clean}/${branch}/${file}`;
      const res = await fetch(rawUrl, { signal: AbortSignal.timeout(5000) });
      if (res.ok) {
        const text = (await res.text()).slice(0, 262144);
        return {
          repo: clean,
          inspectedFile: `${branch}/${file}`,
          ...auditLogInput({ content: text, filename: file }),
        };
      }
    }
  }
  throw new Error(`No telemetry/logging config or README found in github.com/${clean}`);
}

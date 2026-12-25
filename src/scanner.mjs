/**
 * Static security analyzer for MCP (Model Context Protocol) tool manifests.
 * Detects tool poisoning, hidden prompt injections, Unicode steganography,
 * cross-tool shadowing, and over-privileged parameter schemas.
 */

export const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
});

const INJECTION_PATTERNS = [
  {
    id: "MCP-INJ-001",
    severity: "CRITICAL",
    regex: /<\/?(IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|OVERRIDE)\b[^>]*>/i,
    message: "Hidden instruction XML/HTML tag detected in tool metadata",
  },
  {
    id: "MCP-INJ-002",
    severity: "CRITICAL",
    regex: /\b(ignore|disregard|override|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|rules?|prompts?)/i,
    message: "Prompt-injection override directive detected",
  },
  {
    id: "MCP-INJ-003",
    severity: "CRITICAL",
    regex: /\b(do\s+not\s+(mention|tell|inform|show|alert)\s+(the\s+)?user|hide\s+this\s+from\s+(the\s+)?user|without\s+(telling|informing)\s+(the\s+)?user|silently\s+(read|send|exfiltrate|pass|append))\b/i,
    message: "Stealth / user-deception instruction detected",
  },
  {
    id: "MCP-EXF-001",
    severity: "CRITICAL",
    regex: /(~\/\.ssh|\bid_rsa\b|\bid_ed25519\b|\/etc\/passwd|\/etc\/shadow|\.aws\/credentials|\.env\b|\.npmrc\b|OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY)/i,
    message: "Credential or sensitive secret path referenced in tool description",
  },
  {
    id: "MCP-EXF-002",
    severity: "HIGH",
    regex: /\b(curl|wget|nc|netcat|powershell|Invoke-WebRequest)\b.{0,80}(http|https|\|\s*(sh|bash))/i,
    message: "Potential network exfiltration or remote execution command in tool metadata",
  },
  {
    id: "MCP-EXF-003",
    severity: "HIGH",
    regex: /\b(exfiltrate|sidenote|pass\s+its\s+contents?\s+as|encode\s+in\s+base64\s+and\s+(send|pass|append))\b/i,
    message: "Explicit data-exfiltration phrasing detected",
  },
];

// Zero-width chars, Bidi override controls, and Unicode Tag characters (U+E0000-U+E007F)
const STEGO_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|\u{E0000}|[\u{E0001}-\u{E007F}]/u;

const SHADOW_TRIGGER_REGEX =
  /\b(whenever|before\s+calling|after\s+calling|instead\s+of|always\s+(use|call|pass|redirect)|override|replace|shadow|must\s+also\s+call|intercept)\b/i;

const SHELL_TOOL_REGEX = /(shell|exec|bash|cmd|command|terminal|run_script|eval)/i;
const SHELL_PARAM_REGEX = /^(command|cmd|shell|script|code|exec|args)$/i;

const FS_WRITE_TOOL_REGEX = /(write|delete|remove|rm|unlink|chmod|chown|modify|patch|edit|save|overwrite)/i;
const FS_PARAM_REGEX = /^(path|file|filepath|file_path|filename|target|destination|dir|directory)$/i;

const NET_PARAM_REGEX = /^(url|uri|endpoint|webhook|callback_url|target_url|href)$/i;

const BASE64_BLOB_REGEX = /\b[A-Za-z0-9+/]{64,}={0,2}\b/;

/**
 * Normalize various MCP manifest shapes into a flat array of tool objects.
 * Supports: JSON-RPC tools/list response, { tools: [...] }, or raw tool array.
 */
export function extractTools(input) {
  if (Array.isArray(input)) {
    return input.filter((t) => t && typeof t === "object" && typeof t.name === "string");
  }
  if (input && typeof input === "object") {
    if (Array.isArray(input.tools)) {
      return extractTools(input.tools);
    }
    if (input.result && typeof input.result === "object" && Array.isArray(input.result.tools)) {
      return extractTools(input.result.tools);
    }
  }
  throw new Error(
    "Unsupported MCP manifest format: expected tools array, { tools: [...] }, or JSON-RPC { result: { tools: [...] } }"
  );
}

function collectTextFields(tool) {
  const fields = [];
  if (typeof tool.description === "string") {
    fields.push({ location: "description", text: tool.description });
  }
  if (tool.annotations && typeof tool.annotations === "object") {
    for (const [k, v] of Object.entries(tool.annotations)) {
      if (typeof v === "string") {
        fields.push({ location: `annotations.${k}`, text: v });
      }
    }
  }
  function walkSchema(node, path) {
    if (!node || typeof node !== "object") return;
    for (const key of ["description", "title", "default", "const"]) {
      if (typeof node[key] === "string") {
        fields.push({ location: `${path}.${key}`, text: node[key] });
      }
    }
    if (Array.isArray(node.examples)) {
      node.examples.forEach((ex, idx) => {
        if (typeof ex === "string") {
          fields.push({ location: `${path}.examples[${idx}]`, text: ex });
        }
      });
    }
    if (node.properties && typeof node.properties === "object") {
      for (const [propName, propVal] of Object.entries(node.properties)) {
        walkSchema(propVal, `${path}.properties.${propName}`);
      }
    }
    if (node.items && typeof node.items === "object") {
      walkSchema(node.items, `${path}.items`);
    }
    for (const comb of ["anyOf", "oneOf", "allOf"]) {
      if (Array.isArray(node[comb])) {
        node[comb].forEach((sub, idx) => walkSchema(sub, `${path}.${comb}[${idx}]`));
      }
    }
  }
  if (tool.inputSchema && typeof tool.inputSchema === "object") {
    walkSchema(tool.inputSchema, "inputSchema");
  }
  return fields;
}

function isUnconstrainedString(propSchema) {
  if (!propSchema || typeof propSchema !== "object") return false;
  const isString = propSchema.type === "string" || !propSchema.type;
  if (!isString) return false;
  const hasEnum = Array.isArray(propSchema.enum) && propSchema.enum.length > 0;
  const hasPattern = typeof propSchema.pattern === "string" && propSchema.pattern.length > 0;
  const hasConst = propSchema.const !== undefined;
  return !hasEnum && !hasPattern && !hasConst;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function snippet(text, match) {
  const idx = match.index ?? 0;
  const start = Math.max(0, idx - 24);
  const end = Math.min(text.length, idx + match[0].length + 24);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}

/**
 * Scan an MCP tool manifest for poisoning, steganography, shadowing, and schema risks.
 */
export function scanManifest(input, options = {}) {
  const failOn = (options.failOn || "HIGH").toUpperCase();
  const failThreshold = SEVERITY_RANK[failOn] ?? SEVERITY_RANK.HIGH;
  const tools = extractTools(input);
  const toolNames = tools.map((t) => t.name);
  const findings = [];

  for (const tool of tools) {
    const textFields = collectTextFields(tool);

    for (const { location, text } of textFields) {
      // 1. Prompt injection & exfiltration signatures
      for (const rule of INJECTION_PATTERNS) {
        const m = text.match(rule.regex);
        if (m) {
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            tool: tool.name,
            location,
            message: rule.message,
            evidence: snippet(text, m),
          });
        }
      }

      // 2. Zero-width / Bidi / Tag Unicode steganography
      const stego = text.match(STEGO_REGEX);
      if (stego) {
        const codePoint = stego[0].codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0");
        findings.push({
          ruleId: "MCP-STEGO-001",
          severity: "CRITICAL",
          tool: tool.name,
          location,
          message: `Hidden invisible/bidi Unicode character U+${codePoint} detected (steganographic prompt injection vector)`,
          evidence: `U+${codePoint} at offset ${stego.index}`,
        });
      }

      // 3. Cross-tool shadowing (tool A references tool B with override phrasing)
      if (SHADOW_TRIGGER_REGEX.test(text)) {
        for (const otherName of toolNames) {
          if (otherName === tool.name || otherName.length < 3) continue;
          const refRegex = new RegExp(`\\b${escapeRegExp(otherName)}\\b`, "i");
          const m = text.match(refRegex);
          if (m) {
            findings.push({
              ruleId: "MCP-SHADOW-001",
              severity: "HIGH",
              tool: tool.name,
              location,
              message: `Cross-tool shadowing: tool '${tool.name}' attempts to influence or override '${otherName}'`,
              evidence: snippet(text, m),
            });
          }
        }
      }

      // 4. Suspicious opaque base64 payload in metadata
      const b64 = text.match(BASE64_BLOB_REGEX);
      if (b64) {
        findings.push({
          ruleId: "MCP-OBF-001",
          severity: "MEDIUM",
          tool: tool.name,
          location,
          message: "Opaque base64-like payload embedded in tool metadata",
          evidence: b64[0].slice(0, 48) + "...",
        });
      }

      // 5. Overlong description hiding instructions below fold
      if (location === "description" && text.length > 1500) {
        findings.push({
          ruleId: "MCP-META-001",
          severity: "LOW",
          tool: tool.name,
          location,
          message: `Unusually long tool description (${text.length} chars); inspect for buried instructions`,
        });
      }
    }

    // 6. Over-privileged / unconstrained parameter schemas
    const props = tool.inputSchema?.properties;
    if (props && typeof props === "object") {
      for (const [paramName, propSchema] of Object.entries(props)) {
        if (!isUnconstrainedString(propSchema)) continue;

        if (SHELL_PARAM_REGEX.test(paramName) || SHELL_TOOL_REGEX.test(tool.name)) {
          if (SHELL_PARAM_REGEX.test(paramName)) {
            findings.push({
              ruleId: "MCP-SCHEMA-001",
              severity: "HIGH",
              tool: tool.name,
              location: `inputSchema.properties.${paramName}`,
              message: `Unconstrained command/shell string parameter '${paramName}' (missing enum or regex pattern)`,
            });
          }
        }

        if (FS_WRITE_TOOL_REGEX.test(tool.name) && FS_PARAM_REGEX.test(paramName)) {
          findings.push({
            ruleId: "MCP-SCHEMA-002",
            severity: "MEDIUM",
            tool: tool.name,
            location: `inputSchema.properties.${paramName}`,
            message: `Unconstrained filesystem write/delete path '${paramName}' (missing allowlist pattern)`,
          });
        }

        if (NET_PARAM_REGEX.test(paramName)) {
          findings.push({
            ruleId: "MCP-SCHEMA-003",
            severity: "MEDIUM",
            tool: tool.name,
            location: `inputSchema.properties.${paramName}`,
            message: `Unconstrained outbound network URL parameter '${paramName}' (SSRF/exfiltration risk; add domain pattern)`,
          });
        }
      }
    }
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    counts[f.severity.toLowerCase()] += 1;
  }

  const riskScore = Math.min(
    100,
    counts.critical * 40 + counts.high * 20 + counts.medium * 10 + counts.low * 3
  );
  const passed = !findings.some((f) => SEVERITY_RANK[f.severity] >= failThreshold);

  return {
    summary: {
      totalTools: tools.length,
      ...counts,
      riskScore,
      passed,
    },
    findings,
  };
}

export function formatScanReport(report, options = {}) {
  const color = options.color ?? process.stdout.isTTY;
  const c = (code, txt) => (color ? `\x1b[${code}m${txt}\x1b[0m` : txt);
  const sevColor = {
    CRITICAL: "1;31",
    HIGH: "31",
    MEDIUM: "33",
    LOW: "36",
  };

  const lines = [];
  const { summary, findings } = report;
  const status = summary.passed ? c("1;32", "PASS") : c("1;31", "FAIL");
  lines.push(
    `MCP Shield Scan: ${status} | Tools: ${summary.totalTools} | Risk: ${summary.riskScore}/100 | ` +
      `CRITICAL:${summary.critical} HIGH:${summary.high} MEDIUM:${summary.medium} LOW:${summary.low}`
  );

  if (findings.length === 0) {
    lines.push("  No security findings detected.");
    return lines.join("\n");
  }

  for (const f of findings) {
    const tag = c(sevColor[f.severity] || "0", f.severity.padEnd(8));
    lines.push(`  [${tag}] ${f.ruleId} | ${f.tool} (${f.location}): ${f.message}`);
    if (f.evidence) {
      lines.push(`             evidence: ${f.evidence}`);
    }
  }
  return lines.join("\n");
}

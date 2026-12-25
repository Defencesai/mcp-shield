/**
 * Live stdio JSON-RPC 2.0 MCP security proxy.
 * Intercepts tools/list responses in flight, verifies SHA-256 pins and scans
 * for prompt-injection / tool-poisoning, strips or blocks unsafe tools before
 * the LLM host sees them, and rejects direct tools/call to any blocked tool.
 */

import { spawn } from "node:child_process";
import readline from "node:readline";
import { verifyPinfile } from "./pinner.mjs";
import { SEVERITY_RANK, scanManifest } from "./scanner.mjs";

export function startProxy(options) {
  const {
    command,
    args = [],
    lockfile = null,
    strict = false,
    failOn = "HIGH",
    stdin = process.stdin,
    stdout = process.stdout,
    stderr = process.stderr,
  } = options;

  const failThreshold = SEVERITY_RANK[failOn.toUpperCase()] ?? SEVERITY_RANK.HIGH;
  const child = spawn(command, args, {
    stdio: ["pipe", "pipe", "pipe"],
  });

  const pendingMethods = new Map();
  const blockedTools = new Set();

  const log = (msg) => {
    stderr.write(`[mcp-shield] ${msg}\n`);
  };

  child.stderr.on("data", (chunk) => {
    stderr.write(chunk);
  });

  // Client -> Proxy -> Downstream MCP Server
  const clientRl = readline.createInterface({ input: stdin, crlfDelay: Infinity });
  clientRl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      child.stdin.write(line + "\n");
      return;
    }

    if (msg.id !== undefined && typeof msg.method === "string") {
      pendingMethods.set(String(msg.id), msg.method);
    }

    // Block direct tools/call invocations to previously blocked tools
    if (msg.method === "tools/call" && msg.params && typeof msg.params.name === "string") {
      const target = msg.params.name;
      if (blockedTools.has(target)) {
        log(`BLOCKED tools/call to quarantined tool '${target}'`);
        const errResp = {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: {
            code: -32003,
            message: `Blocked by mcp-shield: tool '${target}' failed security scan or SHA-256 pin verification`,
          },
        };
        stdout.write(JSON.stringify(errResp) + "\n");
        if (msg.id !== undefined) pendingMethods.delete(String(msg.id));
        return;
      }
    }

    child.stdin.write(JSON.stringify(msg) + "\n");
  });

  clientRl.on("close", () => {
    if (!child.stdin.destroyed) child.stdin.end();
  });

  // Downstream MCP Server -> Proxy -> Client
  const serverRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  serverRl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      stdout.write(line + "\n");
      return;
    }

    const reqMethod = msg.id !== undefined ? pendingMethods.get(String(msg.id)) : undefined;
    if (msg.id !== undefined) pendingMethods.delete(String(msg.id));

    const isToolsList =
      reqMethod === "tools/list" ||
      (msg.result && typeof msg.result === "object" && Array.isArray(msg.result.tools));

    if (isToolsList && msg.result && Array.isArray(msg.result.tools)) {
      const scan = scanManifest(msg.result.tools, { failOn });
      const badTools = new Set();

      for (const f of scan.findings) {
        if (SEVERITY_RANK[f.severity] >= failThreshold) {
          badTools.add(f.tool);
          log(`QUARANTINE [${f.severity}] ${f.ruleId} on '${f.tool}': ${f.message}`);
        }
      }

      if (lockfile) {
        const ver = verifyPinfile(msg.result.tools, lockfile);
        for (const d of ver.drifts) {
          if (d.type !== "REMOVED_TOOL") {
            badTools.add(d.tool);
          }
          log(`PIN DRIFT [${d.severity}] ${d.type} on '${d.tool}': ${d.message}`);
        }
      }

      for (const t of badTools) blockedTools.add(t);

      if (badTools.size > 0 && strict) {
        const errResp = {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: {
            code: -32003,
            message: `Blocked by mcp-shield (strict mode): ${badTools.size} unsafe/mutated tool(s) detected: ${[...badTools].join(", ")}`,
          },
        };
        stdout.write(JSON.stringify(errResp) + "\n");
        return;
      }

      const safeTools = msg.result.tools.filter((t) => !badTools.has(t.name));
      if (badTools.size > 0) {
        log(
          `Filtered ${badTools.size} poisoned/mutated tool(s); forwarding ${safeTools.length} verified tool(s)`
        );
      }
      const patched = {
        ...msg,
        result: {
          ...msg.result,
          tools: safeTools,
        },
      };
      stdout.write(JSON.stringify(patched) + "\n");
      return;
    }

    stdout.write(JSON.stringify(msg) + "\n");
  });

  return child;
}

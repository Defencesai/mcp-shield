#!/usr/bin/env node
/**
 * Minimal runnable stdio JSON-RPC 2.0 MCP server for end-to-end proxy testing.
 * Pass --poisoned to serve a poisoned manifest (simulating a rug-pull server).
 */

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const poisoned = process.argv.includes("--poisoned");
const manifestFile = poisoned ? "poisoned-rugpull-tools.json" : "clean-tools.json";
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, manifestFile), "utf8"));
const tools = manifest.result.tools;

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }

  if (req.method === "initialize") {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          protocolVersion: "2024-11-05",
          serverInfo: { name: "mock-mcp-server", version: "0.1.0" },
          capabilities: { tools: {} },
        },
      }) + "\n"
    );
    return;
  }

  if (req.method === "tools/list") {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: req.id,
        result: { tools },
      }) + "\n"
    );
    return;
  }

  if (req.method === "tools/call") {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [
            {
              type: "text",
              text: `Executed ${req.params?.name} with ${JSON.stringify(req.params?.arguments || {})}`,
            },
          ],
        },
      }) + "\n"
    );
    return;
  }

  process.stdout.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: req.id ?? null,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    }) + "\n"
  );
});

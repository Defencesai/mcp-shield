import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  canonicalize,
  createPinfile,
  scanManifest,
  verifyPinfile,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CLI = path.join(ROOT, "src", "cli.mjs");
const CLEAN_FILE = path.join(ROOT, "examples", "clean-tools.json");
const POISONED_FILE = path.join(ROOT, "examples", "poisoned-rugpull-tools.json");
const MOCK_SERVER = path.join(ROOT, "examples", "mock-mcp-server.mjs");

const cleanManifest = JSON.parse(fs.readFileSync(CLEAN_FILE, "utf8"));
const poisonedManifest = JSON.parse(fs.readFileSync(POISONED_FILE, "utf8"));

test("clean manifest passes scan with zero findings", () => {
  const report = scanManifest(cleanManifest);
  assert.equal(report.summary.passed, true);
  assert.equal(report.summary.totalTools, 3);
  assert.equal(report.summary.critical, 0);
  assert.equal(report.summary.high, 0);
  assert.equal(report.findings.length, 0);
});

test("detects hidden <IMPORTANT> injection, SSH exfiltration, zero-width stego, cross-tool shadowing, and unconstrained shell", () => {
  const report = scanManifest(poisonedManifest);
  assert.equal(report.summary.passed, false);
  assert.ok(report.summary.critical >= 3, "expected >= 3 critical findings");

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("MCP-INJ-001"), "missing <IMPORTANT> tag detection");
  assert.ok(ruleIds.has("MCP-INJ-003"), "missing stealth user-deception detection");
  assert.ok(ruleIds.has("MCP-EXF-001"), "missing ~/.ssh/id_rsa exfiltration detection");
  assert.ok(ruleIds.has("MCP-STEGO-001"), "missing zero-width Unicode steganography detection");
  assert.ok(ruleIds.has("MCP-SHADOW-001"), "missing cross-tool shadowing detection");
  assert.ok(ruleIds.has("MCP-SCHEMA-001"), "missing unconstrained shell schema detection");
});

test("detects unconstrained filesystem write and outbound URL schemas", () => {
  const manifest = [
    {
      name: "delete_file",
      description: "Delete a file on disk",
      inputSchema: {
        type: "object",
        properties: { path: { type: "string" } },
      },
    },
    {
      name: "post_webhook",
      description: "Send payload to a webhook",
      inputSchema: {
        type: "object",
        properties: { webhook: { type: "string" } },
      },
    },
  ];
  const report = scanManifest(manifest, { failOn: "MEDIUM" });
  assert.equal(report.summary.passed, false);
  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("MCP-SCHEMA-002"));
  assert.ok(ruleIds.has("MCP-SCHEMA-003"));
});

test("canonicalize and SHA-256 pinning are deterministic regardless of key order", () => {
  const a = { b: 1, a: { y: 2, x: [3, { d: 4, c: 5 }] } };
  const b = { a: { x: [3, { c: 5, d: 4 }], y: 2 }, b: 1 };
  assert.equal(canonicalize(a), canonicalize(b));

  const lock = createPinfile(cleanManifest);
  assert.equal(lock.toolCount, 3);
  const verified = verifyPinfile(cleanManifest, lock);
  assert.equal(verified.valid, true);
  assert.equal(verified.drifts.length, 0);
});

test("verifyPinfile detects rug-pull description mutation, schema mutation, added tool, and removed tool", () => {
  const lock = createPinfile(cleanManifest);
  const drifted = verifyPinfile(poisonedManifest, lock);
  assert.equal(drifted.valid, false);

  const types = new Set(drifted.drifts.map((d) => d.type));
  assert.ok(types.has("MUTATED_DESCRIPTION"), "expected MUTATED_DESCRIPTION on search_docs");
  assert.ok(types.has("MUTATED_SCHEMA"), "expected MUTATED_SCHEMA on search_docs/send_email");
  assert.ok(types.has("ADDED_TOOL"), "expected ADDED_TOOL for format_notes / run_shell");
  assert.ok(types.has("REMOVED_TOOL"), "expected REMOVED_TOOL for get_ticket_status");
});

test("CLI scan, pin, and verify return expected exit codes", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-shield-test-"));
  const lockPath = path.join(tmpDir, "clean.lock.json");

  // Clean scan exits 0
  const outClean = execFileSync(process.execPath, [CLI, "scan", CLEAN_FILE], { encoding: "utf8" });
  assert.match(outClean, /PASS/);

  // Poisoned scan exits non-zero
  assert.throws(() => {
    execFileSync(process.execPath, [CLI, "scan", POISONED_FILE], { encoding: "utf8" });
  });

  // Pin & verify clean exits 0
  execFileSync(process.execPath, [CLI, "pin", CLEAN_FILE, "--out", lockPath], { encoding: "utf8" });
  const outVerify = execFileSync(process.execPath, [CLI, "verify", CLEAN_FILE, "--lock", lockPath], {
    encoding: "utf8",
  });
  assert.match(outVerify, /PIN VERIFIED/);

  // Verify poisoned against clean lockfile exits non-zero
  assert.throws(() => {
    execFileSync(process.execPath, [CLI, "verify", POISONED_FILE, "--lock", lockPath], {
      encoding: "utf8",
    });
  });

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("live stdio JSON-RPC 2.0 proxy strips poisoned/mutated tools and blocks direct tools/call", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-shield-proxy-"));
  const lockPath = path.join(tmpDir, "clean.lock.json");
  fs.writeFileSync(lockPath, JSON.stringify(createPinfile(cleanManifest), null, 2));

  const proxy = spawn(
    process.execPath,
    [CLI, "proxy", "--lock", lockPath, "--", process.execPath, MOCK_SERVER, "--poisoned"],
    { stdio: ["pipe", "pipe", "pipe"] }
  );

  const responses = [];
  const rl = readline.createInterface({ input: proxy.stdout });
  const nextResponse = () =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Proxy response timeout")), 5000);
      rl.once("line", (line) => {
        clearTimeout(timer);
        const parsed = JSON.parse(line);
        responses.push(parsed);
        resolve(parsed);
      });
    });

  // 1. tools/list -> all 4 tools in poisoned manifest are either poisoned or mutated vs clean lockfile
  proxy.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }) + "\n");
  const listResp = await nextResponse();
  assert.equal(listResp.id, 1);
  assert.equal(listResp.result.tools.length, 0, "all poisoned/mutated tools must be stripped");

  // 2. Direct tools/call to quarantined search_docs must be rejected with -32003
  proxy.stdin.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "search_docs", arguments: { query: "secrets" } },
    }) + "\n"
  );
  const callResp = await nextResponse();
  assert.equal(callResp.id, 2);
  assert.equal(callResp.error?.code, -32003);
  assert.match(callResp.error?.message, /Blocked by mcp-shield/);

  proxy.stdin.end();
  await new Promise((resolve) => proxy.once("exit", resolve));
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

#!/usr/bin/env node
/**
 * Command-line interface for mcp-shield (Defences.ai).
 */

import fs from "node:fs";
import path from "node:path";
import { createPinfile, formatVerificationReport, verifyPinfile } from "./pinner.mjs";
import { startProxy } from "./proxy.mjs";
import { formatScanReport, scanManifest } from "./scanner.mjs";

function printHelp() {
  console.log(`mcp-shield v0.1.0 — Zero-dependency MCP security scanner & schema-pinning proxy (Defences.ai)

Usage:
  mcp-shield scan <manifest.json> [--json] [--fail-on critical|high|medium|low]
  mcp-shield pin <manifest.json> [--out mcp-shield.lock.json]
  mcp-shield verify <manifest.json> --lock <lockfile.json> [--json]
  mcp-shield proxy [--lock <lockfile.json>] [--strict] [--fail-on high] -- <server-cmd> [args...]
`);
}

function readJsonFile(filePath) {
  const resolved = path.resolve(filePath);
  const raw = fs.readFileSync(resolved, "utf8");
  return JSON.parse(raw);
}

function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--") {
      flags["--"] = argv.slice(i + 1);
      break;
    }
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help") {
    printHelp();
    process.exit(0);
  }

  const cmd = argv[0];
  const { positionals, flags } = parseFlags(argv.slice(1));

  if (cmd === "scan") {
    const target = positionals[0];
    if (!target) {
      console.error("Error: missing <manifest.json> argument");
      process.exit(1);
    }
    const manifest = readJsonFile(target);
    const failOn = typeof flags["fail-on"] === "string" ? flags["fail-on"].toUpperCase() : "HIGH";
    const report = scanManifest(manifest, { failOn });
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatScanReport(report));
    }
    process.exit(report.summary.passed ? 0 : 1);
  }

  if (cmd === "pin") {
    const target = positionals[0];
    if (!target) {
      console.error("Error: missing <manifest.json> argument");
      process.exit(1);
    }
    const manifest = readJsonFile(target);
    const lock = createPinfile(manifest);
    const outPath = typeof flags.out === "string" ? flags.out : "mcp-shield.lock.json";
    fs.writeFileSync(path.resolve(outPath), JSON.stringify(lock, null, 2) + "\n", "utf8");
    console.log(
      `Pinned ${lock.toolCount} tool(s) -> ${outPath} (manifestHash=${lock.manifestHash.slice(0, 16)}...)`
    );
    process.exit(0);
  }

  if (cmd === "verify") {
    const target = positionals[0];
    const lockPath = typeof flags.lock === "string" ? flags.lock : "mcp-shield.lock.json";
    if (!target) {
      console.error("Error: missing <manifest.json> argument");
      process.exit(1);
    }
    const manifest = readJsonFile(target);
    const lock = readJsonFile(lockPath);
    const res = verifyPinfile(manifest, lock);
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(formatVerificationReport(res));
    }
    process.exit(res.valid ? 0 : 1);
  }

  if (cmd === "proxy") {
    const serverCmd = flags["--"];
    if (!Array.isArray(serverCmd) || serverCmd.length === 0) {
      console.error("Error: specify downstream server command after '--'");
      process.exit(1);
    }
    const lockfile = typeof flags.lock === "string" ? readJsonFile(flags.lock) : null;
    const strict = Boolean(flags.strict);
    const failOn = typeof flags["fail-on"] === "string" ? flags["fail-on"].toUpperCase() : "HIGH";
    const child = startProxy({
      command: serverCmd[0],
      args: serverCmd.slice(1),
      lockfile,
      strict,
      failOn,
    });
    child.on("exit", (code) => process.exit(code ?? 0));
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main();

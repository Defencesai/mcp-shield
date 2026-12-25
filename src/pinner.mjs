/**
 * Deterministic canonical JSON serializer and SHA-256 schema-pinning verifier
 * to detect MCP tool rug-pulls and silent description/schema mutations.
 */

import { createHash } from "node:crypto";
import { extractTools } from "./scanner.mjs";

/**
 * Recursively serialize any JSON-compatible value with sorted object keys.
 */
export function canonicalize(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalize(item)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  const entries = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    entries.push(JSON.stringify(k) + ":" + canonicalize(value[k]));
  }
  return "{" + entries.join(",") + "}";
}

export function sha256(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function hashTool(tool) {
  const normalized = {
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? {},
    annotations: tool.annotations ?? {},
  };
  return {
    sha256: sha256(canonicalize(normalized)),
    descriptionHash: sha256(canonicalize(normalized.description)),
    schemaHash: sha256(canonicalize(normalized.inputSchema)),
  };
}

export function createPinfile(input) {
  const tools = extractTools(input).slice().sort((a, b) => a.name.localeCompare(b.name));
  const pins = {};
  for (const tool of tools) {
    pins[tool.name] = hashTool(tool);
  }
  const manifestHash = sha256(canonicalize(pins));
  return {
    version: "1.0",
    algorithm: "sha256",
    generatedAt: new Date().toISOString(),
    manifestHash,
    toolCount: tools.length,
    tools: pins,
  };
}

export function verifyPinfile(input, lockfile) {
  if (!lockfile || typeof lockfile !== "object" || !lockfile.tools) {
    throw new Error("Invalid lockfile: missing 'tools' pin map");
  }
  const currentTools = extractTools(input);
  const currentMap = new Map(currentTools.map((t) => [t.name, t]));
  const drifts = [];

  for (const [name, expected] of Object.entries(lockfile.tools)) {
    const tool = currentMap.get(name);
    if (!tool) {
      drifts.push({
        type: "REMOVED_TOOL",
        severity: "MEDIUM",
        tool: name,
        message: `Pinned tool '${name}' was removed from server manifest`,
        expected: expected.sha256,
      });
      continue;
    }
    const actual = hashTool(tool);
    if (actual.sha256 !== expected.sha256) {
      if (actual.descriptionHash !== expected.descriptionHash) {
        drifts.push({
          type: "MUTATED_DESCRIPTION",
          severity: "CRITICAL",
          tool: name,
          message: `RUG-PULL ALERT: tool '${name}' description mutated since pinning`,
          expected: expected.descriptionHash,
          actual: actual.descriptionHash,
        });
      }
      if (actual.schemaHash !== expected.schemaHash) {
        drifts.push({
          type: "MUTATED_SCHEMA",
          severity: "CRITICAL",
          tool: name,
          message: `RUG-PULL ALERT: tool '${name}' inputSchema mutated since pinning`,
          expected: expected.schemaHash,
          actual: actual.schemaHash,
        });
      }
      if (
        actual.descriptionHash === expected.descriptionHash &&
        actual.schemaHash === expected.schemaHash
      ) {
        drifts.push({
          type: "MUTATED_TOOL",
          severity: "HIGH",
          tool: name,
          message: `Tool '${name}' metadata/annotations mutated since pinning`,
          expected: expected.sha256,
          actual: actual.sha256,
        });
      }
    }
  }

  for (const name of currentMap.keys()) {
    if (!Object.prototype.hasOwnProperty.call(lockfile.tools, name)) {
      drifts.push({
        type: "ADDED_TOOL",
        severity: "HIGH",
        tool: name,
        message: `Unpinned tool '${name}' appeared in server manifest`,
        actual: hashTool(currentMap.get(name)).sha256,
      });
    }
  }

  return {
    valid: drifts.length === 0,
    checkedTools: currentTools.length,
    drifts,
  };
}

export function formatVerificationReport(result, options = {}) {
  const color = options.color ?? process.stdout.isTTY;
  const c = (code, txt) => (color ? `\x1b[${code}m${txt}\x1b[0m` : txt);

  if (result.valid) {
    return c(
      "1;32",
      `PIN VERIFIED: ${result.checkedTools} tool(s) match SHA-256 lockfile with zero drift.`
    );
  }
  const lines = [
    c(
      "1;31",
      `PIN DRIFT DETECTED: ${result.drifts.length} mutation(s) across ${result.checkedTools} tool(s)`
    ),
  ];
  for (const d of result.drifts) {
    lines.push(`  [${d.severity.padEnd(8)}] ${d.type} | ${d.tool}: ${d.message}`);
  }
  return lines.join("\n");
}

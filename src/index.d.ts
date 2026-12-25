export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface McpTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  tool: string;
  location: string;
  message: string;
  evidence?: string;
}

export interface ScanSummary {
  totalTools: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  riskScore: number;
  passed: boolean;
}

export interface ScanReport {
  summary: ScanSummary;
  findings: Finding[];
}

export interface ToolPin {
  sha256: string;
  descriptionHash: string;
  schemaHash: string;
}

export interface Pinfile {
  version: string;
  algorithm: "sha256";
  generatedAt: string;
  manifestHash: string;
  toolCount: number;
  tools: Record<string, ToolPin>;
}

export interface DriftItem {
  type: "MUTATED_DESCRIPTION" | "MUTATED_SCHEMA" | "MUTATED_TOOL" | "ADDED_TOOL" | "REMOVED_TOOL";
  severity: Severity;
  tool: string;
  message: string;
  expected?: string;
  actual?: string;
}

export interface VerificationResult {
  valid: boolean;
  checkedTools: number;
  drifts: DriftItem[];
}

export interface ProxyOptions {
  command: string;
  args?: string[];
  lockfile?: Pinfile | null;
  strict?: boolean;
  failOn?: Severity;
  stdin?: NodeJS.ReadableStream;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
}

export declare const SEVERITY_RANK: Record<Severity, number>;
export declare function extractTools(input: unknown): McpTool[];
export declare function scanManifest(input: unknown, options?: { failOn?: Severity }): ScanReport;
export declare function formatScanReport(report: ScanReport, options?: { color?: boolean }): string;
export declare function canonicalize(value: unknown): string;
export declare function sha256(text: string): string;
export declare function hashTool(tool: McpTool): ToolPin;
export declare function createPinfile(input: unknown): Pinfile;
export declare function verifyPinfile(input: unknown, lockfile: Pinfile): VerificationResult;
export declare function formatVerificationReport(result: VerificationResult, options?: { color?: boolean }): string;
export declare function startProxy(options: ProxyOptions): import("node:child_process").ChildProcess;

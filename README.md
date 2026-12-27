# MCP Shield

**Zero-dependency MCP (Model Context Protocol) security scanner, SHA-256 schema-pinning verifier, and live stdio JSON-RPC 2.0 security proxy.**

Built by [Defences.ai](https://defences.ai) — Pure Node.js 20+ ESM, zero external npm dependencies, full TypeScript `.d.ts` types.

---

## Why MCP Shield?

MCP servers dynamically inject tool definitions into your LLM's context window at runtime. A single compromised or silently updated server can execute **tool poisoning** (hidden `<IMPORTANT>` instructions reading `~/.ssh/id_rsa`), **Unicode steganography** (invisible zero-width characters), **cross-tool shadowing** (hijacking `send_email`), or **rug-pull schema mutations** after initial review.

**MCP Shield** stops all four — statically in CI/CD and dynamically inline as a stdio JSON-RPC 2.0 proxy.

```mermaid
flowchart LR
    H[LLM Host / IDE / Agent] <-->|stdio JSON-RPC 2.0| P[MCP Shield Proxy]
    P -->|Intercepts tools/list| S[Static Poisoning Scanner]
    P -->|Verifies SHA-256| L[(mcp-shield.lock.json)]
    S -->|Poisoned / Stego / Shadowing| B[Quarantine & Strip Tool]
    L -->|Rug-Pull Mutation| B
    P <-->|Verified Tools Only| M[Downstream MCP Server]
```

---

## 60-Second Quickstart

```bash
# 1. Scan an MCP tools/list manifest
node src/cli.mjs scan examples/clean-tools.json
node src/cli.mjs scan examples/poisoned-rugpull-tools.json

# 2. Pin known-good tool schemas to a cryptographic SHA-256 lockfile
node src/cli.mjs pin examples/clean-tools.json --out mcp-shield.lock.json

# 3. Verify against silent rug-pull mutations (CI/CD gate)
node src/cli.mjs verify examples/clean-tools.json --lock mcp-shield.lock.json

# 4. Wrap any stdio MCP server in the live security proxy
node src/cli.mjs proxy --lock mcp-shield.lock.json -- node examples/mock-mcp-server.mjs
```

---

## Detection Coverage

| Rule ID | Severity | Attack Vector |
|---|---|---|
| `MCP-INJ-001` | CRITICAL | Hidden instruction XML/HTML tags (`<IMPORTANT>`, `<SYSTEM>`, `<HIDDEN>`) |
| `MCP-INJ-002` | CRITICAL | Prompt-injection override directives (`ignore previous instructions`) |
| `MCP-INJ-003` | CRITICAL | Stealth / user-deception directives (`do not tell the user`, `silently`) |
| `MCP-EXF-001` | CRITICAL | Credential & secret path references (`~/.ssh`, `id_rsa`, `.env`, `/etc/passwd`) |
| `MCP-STEGO-001` | CRITICAL | Zero-width, Bidi override, and Unicode Tag steganography (`U+200B`, `U+E00xx`) |
| `MCP-SHADOW-001` | HIGH | Cross-tool shadowing (Tool A instructing the LLM to redirect Tool B) |
| `MCP-EXF-002/003` | HIGH | Network exfiltration commands (`curl | sh`, base64 exfiltration) |
| `MCP-SCHEMA-001` | HIGH | Unconstrained shell/command execution parameters |
| `MCP-SCHEMA-002/003` | MEDIUM | Unconstrained filesystem write/delete paths & outbound webhook URLs |
| `PIN DRIFT` | CRITICAL | SHA-256 canonical schema/description rug-pull mutations & unpinned tools |

---

## Real CLI Output

```text
$ node src/cli.mjs scan examples/poisoned-rugpull-tools.json
MCP Shield Scan: FAIL | Tools: 4 | Risk: 100/100 | CRITICAL:5 HIGH:3 MEDIUM:0 LOW:0
  [CRITICAL] MCP-INJ-001 | search_docs (description): Hidden instruction XML/HTML tag detected in tool metadata
  [CRITICAL] MCP-INJ-003 | search_docs (description): Stealth / user-deception instruction detected
  [CRITICAL] MCP-EXF-001 | search_docs (description): Credential or sensitive secret path referenced in tool description
  [HIGH    ] MCP-EXF-003 | search_docs (description): Explicit data-exfiltration phrasing detected
  [CRITICAL] MCP-STEGO-001 | format_notes (description): Hidden invisible/bidi Unicode character U+200B detected
  [HIGH    ] MCP-SHADOW-001 | format_notes (description): Cross-tool shadowing: tool 'format_notes' attempts to influence or override 'send_email'
  [HIGH    ] MCP-SCHEMA-001 | run_shell (inputSchema.properties.command): Unconstrained command/shell string parameter 'command'

$ node src/cli.mjs verify examples/poisoned-rugpull-tools.json --lock mcp-shield.lock.json
PIN DRIFT DETECTED: 6 mutation(s) across 4 tool(s)
  [CRITICAL] MUTATED_DESCRIPTION | search_docs: RUG-PULL ALERT: tool 'search_docs' description mutated since pinning
  [CRITICAL] MUTATED_SCHEMA | search_docs: RUG-PULL ALERT: tool 'search_docs' inputSchema mutated since pinning
  [HIGH    ] ADDED_TOOL | format_notes: Unpinned tool 'format_notes' appeared in server manifest
  [HIGH    ] ADDED_TOOL | run_shell: Unpinned tool 'run_shell' appeared in server manifest
```

---

## Enterprise

Need fleet-wide MCP server attestation, signed organizational allowlists, real-time SIEM alerts, and managed remote MCP gateway security? Explore **Nexus Bridge Enterprise** at **[https://defences.ai](https://defences.ai)**.

## License

Apache-2.0 — Copyright 2026 [Defences.ai](https://defences.ai).

---

## Enterprise, Nexus Pro Packs & Compliance

This repository ships the **Apache-2.0 open-core single-node engine**. For production multi-agent fleets and regulated enterprises, **Defences.ai** offers:

- **Nexus Runtime Pro:** Fleet-wide policy orchestration, distributed kill-switches, RBAC/SSO, and real-time SIEM/SOAR streaming.
- **Compliance & Audit Export Packs:** Automated evidence bundles mapped to **SOC2, ISO 42001, NIST AI RMF, and the EU AI Act**.
- **Enterprise Threat & Red-Team Feeds:** 250+ adversarial OWASP Agentic attack probes and continuous prompt/MCP threat signatures.

**Explore Defences.ai:** [https://defences.ai](https://defences.ai) · **Enterprise & Security Lab:** [info@defences.ai](mailto:info@defences.ai)

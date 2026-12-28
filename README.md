# a2a-mcp-bridge-kit

**Zero-dependency Python (`>=3.11`) CLI and strictly read-only 5-tool stdio MCP server for Google A2A (`/.well-known/agent.json`) validation, bidirectional A2A↔MCP schema translation, fail-closed SSRF/auth security auditing (`A2M001`–`A2M010`), federated DAG route verification, and SARIF 2.1.0 export.**

[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](https://www.python.org/)
[![PyPI](https://img.shields.io/pypi/v/chaladshop-a2a-mcp-bridge-kit.svg)](https://pypi.org/project/chaladshop-a2a-mcp-bridge-kit/)
[![Dependencies: 0](https://img.shields.io/badge/runtime%20deps-0%20(stdlib%20only)-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

![a2a-mcp-bridge-kit live demo](https://www.chaladshop.store/demos/media/demo-a2a-mcp-bridge-kit.gif)

[Watch Narrated HD Demo (MP4)](https://www.chaladshop.store/demos/media/demo-a2a-mcp-bridge-kit.mp4) · [PyPI Package](https://pypi.org/project/chaladshop-a2a-mcp-bridge-kit/) · [Storefront](https://www.chaladshop.store)

---

## Why `a2a-mcp-bridge-kit`?

Bridging Google's **Agent-to-Agent (A2A)** protocol (`/.well-known/agent.json`) with **Model Context Protocol (MCP)** tools exposes teams to subtle cross-protocol failure modes: SSRF into cloud metadata (`169.254.169.254`, `fd00:ec2::254`, IPv6-mapped IPv4, octal/hex/decimal IP obfuscation), exposed bearer tokens in Agent Cards, wildcard OAuth scopes, prompt-injection payloads hidden with invisible Unicode tags, external JSON Schema `$ref` smuggling, and infinite multi-agent delegation loops.

`a2a-mcp-bridge-kit` enforces deterministic, offline, **fail-closed** guardrails (`A2M001`–`A2M010`) with zero external dependencies and zero network/DNS calls.

## 5 Strictly Read-Only Stdio MCP Tools

Every MCP tool runs purely offline in-memory, never opens local filesystem paths from tool arguments, and advertises `readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false`:

| Tool | Purpose | Fail-Closed Behavior |
|---|---|---|
| `validate_agent_card` | Validate `/.well-known/agent.json` against `A2M001`–`A2M010` | Returns `decision: "DENY"` on any schema, SSRF, auth, secret, or webhook violation |
| `translate_a2a_to_mcp` | Translate allowlisted A2A skills into bounded MCP tool schemas | Refuses to emit tools (`tools: []`) if any `A2M001`–`A2M010` rule triggers |
| `translate_mcp_to_a2a` | Generate a compliant A2A Agent Card from allowlisted MCP tools | Blocks `$ref`, missing `additionalProperties: false`, SSRF endpoints, or weak auth |
| `audit_bridge_security` | Unified security audit across Agent Cards, MCP tools, and bridge config | Scores 0–100, redacts all detected secrets to `[REDACTED:A2M006]`, explains any rule |
| `plan_federated_task_route` | Verify multi-agent delegation DAGs before execution | Blocks cycles, self-loops, diamond fan-out amplification, deadline overflow, and MIME mismatches |

## Deterministic Fail-Closed Rules (`A2M001`–`A2M010`)

| Rule | Severity | CWE | What It Enforces |
|---|---|---|---|
| `A2M001` | CRITICAL | CWE-20 | Valid `/.well-known/agent.json` schema, SemVer, unique skill IDs, rejects duplicate JSON keys & `NaN`/`Infinity` |
| `A2M002` | CRITICAL | CWE-319 | Mandatory `https://`, TLS >= 1.2, `verify_tls=true`, non-anonymous authentication |
| `A2M003` | CRITICAL | CWE-918 | Blocks SSRF private/loopback/link-local/CGNAT/metadata IPs, IPv6-mapped/NAT64/6to4, octal/hex/decimal IPs, `userinfo@`, backslashes, and internal hosts |
| `A2M004` | HIGH | CWE-269 | Blocks wildcard scopes (`*`, `read:*`, `admin`), Basic/Digest auth, deprecated OAuth2 implicit/password flows, and query/cookie API keys |
| `A2M005` | HIGH | CWE-400 | Enforces hard ceilings on payload bytes (256 KiB), JSON depth (20), AST nodes (10k), skill/tool counts (64), and schema `maxLength`/`maxItems` |
| `A2M006` | CRITICAL | CWE-798 | Detects & redacts Bearer/Basic tokens, JWTs, PEM keys, vendor tokens, URL query secrets, and base64-encoded secrets (`[REDACTED:A2M006]`) |
| `A2M007` | HIGH | CWE-74 | Strict ASCII identifier grammar `^[a-z][a-z0-9_-]{0,63}$`, collision detection, BiDi/invisible-tag/zero-width Unicode smuggling, and prompt-injection signatures |
| `A2M008` | CRITICAL | CWE-345 | Webhook/push-notification HTTPS/SSRF validation, cryptographic signing (`HMAC-SHA256`/`Ed25519`/`ES256`/`RS256`), replay window (`<=300s`), domain allowlist |
| `A2M009` | HIGH | CWE-835 | Strict integer `timeout_ms`, `max_hops`, `max_fanout`, `max_total_tasks` (rejects `bool` confusion), 3-color DFS cycle detection, DAG amplification & deadline math |
| `A2M010` | HIGH | CWE-863 | Explicit non-empty allowlist, safe MIME modes, blocks external `$ref` and `additionalProperties: true`, enforces `read_only_only` boundary |

## Quick Start

```bash
# Install from PyPI or editable source
pip install chaladshop-a2a-mcp-bridge-kit

# Run deterministic offline self-test
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli self-test

# Validate a healthy Agent Card (exit code 0)
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli validate --file examples/healthy_agent_card.json --format table

# Validate an insecure Agent Card and export SARIF 2.1.0 for GitHub Code Scanning (exit code 2)
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli validate --file examples/insecure_agent_card.json --format sarif

# Bidirectional schema translation
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli a2a-to-mcp \
  --file examples/healthy_agent_card.json \
  --allow lookup_sla_status,summarize_incident \
  --namespace acme

PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli mcp-to-a2a \
  --file examples/sample_mcp_tools.json \
  --endpoint https://bridge.acme.example/a2a/v1 \
  --allow query_invoices,get_sla_report

# Unified bridge audit & federated route verification
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli audit --file examples/healthy_bridge_audit.json --format table
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli plan-route --file examples/healthy_route.json --format markdown

# Start strictly read-only 5-tool stdio MCP server
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli mcp
```

## MCP Client Configuration (Claude Desktop / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "a2a-mcp-bridge-kit": {
      "command": "a2a-mcp-bridge",
      "args": ["mcp"]
    }
  }
}
```

## Pro Pack ($49 Commercial License)

Need production-ready templates to ship federated A2A↔MCP gateways faster? The **a2a-mcp-bridge-kit Pro Pack** includes:
- 12 production `/.well-known/agent.json` Agent Card templates (Enterprise Support, FinOps, Security Auditor, CRM, DevOps, Multi-Agent Router, Compliance, HR, SRE, Legal Review, Data Catalog, SOC Triage)
- Bidirectional A2A↔MCP translation presets & policy bundles
- Cloudflare Worker edge A2A↔MCP bridge template with HMAC/replay protection
- Drop-in GitHub Actions SARIF 2.1.0 CI Security Gate workflow
- Enterprise OAuth2 / mTLS Federation Security Checklist + Commercial License

Available at [https://www.chaladshop.store](https://www.chaladshop.store).

## License

Open-Core CLI & Stdio MCP Server: **MIT License** (see [LICENSE](LICENSE)).

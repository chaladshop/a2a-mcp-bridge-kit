---
name: a2a-mcp-bridge-kit
description: Use when validating Google A2A /.well-known/agent.json Agent Cards, translating schemas bidirectionally between A2A and MCP, auditing federated bridge configs against A2M001-A2M010 with SARIF 2.1.0 output, or planning bounded acyclic multi-agent routes.
---

# a2a-mcp-bridge-kit

Zero-dependency Python >=3.11 CLI (`a2a-mcp-bridge`) and strictly read-only 5-tool stdio MCP server for bridging Google's Agent-to-Agent (A2A) protocol and the Model Context Protocol (MCP) safely.

## When to Trigger
- Validating a `/.well-known/agent.json` Agent Card against schema, HTTPS/TLS, SSRF, auth scope, DoS, secret-hygiene, prompt-injection, and webhook signature rules (`A2M001`–`A2M010`).
- Translating allowlisted A2A Agent Card skills into strictly bounded, read-only MCP tool schemas (`translate_a2a_to_mcp`).
- Generating a compliant A2A `/.well-known/agent.json` Agent Card from allowlisted MCP tool definitions (`translate_mcp_to_a2a`).
- Auditing enterprise A2A↔MCP bridge bundles with automated secret redaction and SARIF 2.1.0 output for GitHub Code Scanning.
- Planning and verifying multi-agent federated task routes for cycles, fan-out amplification, deadline compliance, and hop MIME compatibility.

## 5 Strictly Read-Only Stdio MCP Tools
1. `validate_agent_card(agent_card, policy?)` — Validate an inline A2A Agent Card JSON object/string against `A2M001`–`A2M010`.
2. `translate_a2a_to_mcp(agent_card, allowlist, namespace?, read_only_only?, policy?)` — Translate allowlisted A2A skills to bounded MCP tools (fails closed with `tools=[]` on any policy violation).
3. `translate_mcp_to_a2a(mcp_tools, endpoint_url, auth_config, allowlist, ...)` — Translate allowlisted MCP tools into a strictly validated A2A Agent Card.
4. `audit_bridge_security(agent_cards?, mcp_tools?, bridge_config?, explain_rule_id?)` — Unified A2A/MCP/bridge security audit across `A2M001`–`A2M010` or deterministic rule explainer.
5. `plan_federated_task_route(agents, edges, budget, allowlist, policy?)` — Verify acyclic DAG execution order, hop depth, fan-out amplification, critical-path deadline, and per-hop MIME compatibility.

## CLI Quick Reference

```bash
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli self-test
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli validate --file examples/healthy_agent_card.json --format table
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli validate --file examples/insecure_agent_card.json --format sarif
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli a2a-to-mcp --file examples/healthy_agent_card.json --allow lookup_sla_status,summarize_incident --namespace support
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli mcp-to-a2a --file examples/sample_mcp_tools.json --endpoint https://bridge.acme.example/a2a/v1 --allow query_invoices,get_sla_report
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli audit --file examples/healthy_bridge_audit.json --format table
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli plan-route --file examples/healthy_route.json --format markdown
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli explain A2M003
PYTHONPATH=src python3 -m a2a_mcp_bridge_kit.cli mcp
```

## Fail-Closed Security Invariants
- Pure offline analysis: zero network calls, zero DNS lookups, and zero local filesystem access from MCP tool inputs.
- Blocks SSRF private/loopback/link-local/cloud-metadata IPs, IPv6-mapped IPv4, octal/hex/decimal IPv4 obfuscation, `userinfo@`, and internal hostnames (`A2M003`).
- Rejects duplicate JSON keys, `NaN`/`Infinity`, oversized frames, and deep recursion bombs pre-parse (`A2M001`, `A2M005`).
- Redacts all detected credentials to `[REDACTED:A2M006]` before emitting CLI, SARIF, or MCP JSON-RPC responses.

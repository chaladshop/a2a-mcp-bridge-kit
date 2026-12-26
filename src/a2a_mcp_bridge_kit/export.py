"""Deterministic output formatters (ASCII table, Markdown, JSON, and SARIF 2.1.0)."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .rules import RULES_CATALOG
from .text_guard import redact_obj


def format_audit_table(report: dict[str, Any]) -> str:
    """Render an A2M001-A2M010 report as a compact ASCII security table."""
    safe = redact_obj(report)
    decision = safe.get("decision", "DENY")
    score = safe.get("score", 0)
    risk = safe.get("risk_level", "UNKNOWN")
    lines = [
        f"A2A<->MCP Security Audit: {score}/100 ({decision}, risk={risk})",
        "-" * 82,
    ]
    findings = safe.get("findings") or []
    if not findings:
        lines.append("PASS: Zero violations across A2M001-A2M010.")
        return "\n".join(lines)
    for f in findings:
        lines.append(f"[{f['severity']:<8}] {f['rule_id']} ({f.get('cwe', '')})  {f['title']}")
        lines.append(f"           Path:     {f.get('path', '$')}")
        lines.append(f"           Detail:   {f['detail']}")
        lines.append(f"           Evidence: {f['evidence']}")
        lines.append(f"           Fix:      {f['remediation']}")
    return "\n".join(lines)


def format_sarif(report: dict[str, Any], target_uri: str = ".well-known/agent.json") -> str:
    """Export A2M001-A2M010 findings as SARIF 2.1.0 JSON for GitHub Code Scanning."""
    safe = redact_obj(report)
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

    rules_meta = []
    for rid in sorted(RULES_CATALOG):
        meta = RULES_CATALOG[rid]
        rules_meta.append({
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["summary"]},
            "help": {"text": meta["remediation"]},
            "properties": {
                "security-severity": "9.0" if meta["severity"] == "CRITICAL" else "7.5",
                "tags": ["security", "a2a", "mcp", meta["cwe"]],
            },
        })

    results = []
    for f in safe.get("findings") or []:
        results.append({
            "ruleId": f["rule_id"],
            "level": level_map.get(f["severity"], "warning"),
            "message": {
                "text": f"{f['title']} at {f.get('path', '$')}: {f['detail']} (Evidence: {f['evidence']}). Fix: {f['remediation']}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": target_uri},
                    "region": {"startLine": 1},
                }
            }],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "a2a-mcp-bridge-kit",
                    "version": __version__,
                    "informationUri": "https://github.com/chaladshop/a2a-mcp-bridge-kit",
                    "rules": rules_meta,
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def format_translation_markdown(result: dict[str, Any]) -> str:
    """Render translated MCP tools or A2A Agent Card summary as Markdown."""
    safe = redact_obj(result)
    lines = [
        f"# A2A<->MCP Bridge Translation ({safe.get('decision', 'DENY')} · score={safe.get('score', 0)}/100)",
        "",
    ]
    if not safe.get("ok"):
        lines.append("## Blocked Violations (Fail-Closed)")
        for f in safe.get("findings") or []:
            lines.append(f"- **{f['rule_id']}** [{f['severity']}] `{f.get('path', '$')}` — {f['detail']}")
        return "\n".join(lines)

    if "tools" in safe:
        lines.append(f"## Emitted MCP Tools ({safe.get('tool_count', 0)})")
        for t in safe.get("tools") or []:
            ann = t.get("annotations") or {}
            lines.append(f"- **`{t['name']}`** (readOnly={ann.get('readOnlyHint')}, destructive={ann.get('destructiveHint')}): {t['description']}")
    elif safe.get("agent_card"):
        card = safe["agent_card"]
        lines.append(f"## Emitted A2A Agent Card: `{card.get('name')}` v{card.get('version')}")
        lines.append(f"- URL: `{card.get('url')}`")
        lines.append(f"- Skills: `{len(card.get('skills') or [])}`")
    return "\n".join(lines)


def format_route_markdown(result: dict[str, Any]) -> str:
    """Render federated task route verification plan as Markdown."""
    safe = redact_obj(result)
    lines = [
        f"# Federated A2A Task Route Plan ({safe.get('decision', 'DENY')} · score={safe.get('score', 0)}/100)",
        "",
    ]
    if not safe.get("ok") or not safe.get("route_plan"):
        lines.append("## Route Blocked (Fail-Closed)")
        for f in safe.get("findings") or []:
            lines.append(f"- **{f['rule_id']}** [{f['severity']}] `{f.get('path', '$')}` — {f['detail']}")
        return "\n".join(lines)

    plan = safe["route_plan"]
    m = plan["metrics"]
    lines.append(f"- **Topological Order:** `{' -> '.join(plan['topological_order'])}`")
    lines.append(f"- **Hops:** `{m['max_hops_observed']}` | **Max Fan-Out:** `{m['max_fanout_observed']}` | **Worst-Case Tasks:** `{m['worst_case_task_executions']}`")
    lines.append(f"- **Critical-Path Latency:** `{m['critical_path_timeout_ms']} ms` / `{m['parent_deadline_ms']} ms` deadline")
    return "\n".join(lines)

"""Bidirectional allowlist-gated A2A <-> MCP schema translator (fail-closed)."""

from __future__ import annotations

import copy
from typing import Any

from .limits import MAX_ID_LEN, MAX_MCP_TOOLS, MAX_STRING_LEN
from .net_guard import validate_endpoint_url
from .rules import (
    MCP_COMPATIBLE_MIME_MODES,
    MUTATING_VERB_RE,
    SEMVER_RE,
    _audit_mime_modes,
    _coerce_json_input,
    _walk_strings_for_secrets_and_limits,
    audit_auth_config,
    audit_mcp_json_schema,
    finalize_report,
    make_finding,
    validate_agent_card,
)
from .text_guard import (
    detect_prompt_injection,
    detect_unicode_smuggling,
    is_valid_strict_id,
    normalize_identifier,
    redact_obj,
)


def _validate_allowlist(allowlist: Any, path: str, findings: list[dict[str, Any]]) -> set[str]:
    if not isinstance(allowlist, list) or not [x for x in allowlist if isinstance(x, str) and x.strip()]:
        findings.append(
            make_finding(
                "A2M010",
                path,
                "Explicit non-empty allowlist is required for fail-closed A2A<->MCP translation",
                path,
            )
        )
        return set()
    allowed: set[str] = set()
    for idx, entry in enumerate(allowlist):
        if not isinstance(entry, str) or not entry.strip():
            findings.append(make_finding("A2M010", f"{path}[{idx}]", "Allowlist entry must be a non-empty string", f"{path}[{idx}]"))
            continue
        if "*" in entry:
            findings.append(make_finding("A2M010", f"{path}[{idx}]", f"Wildcard allowlist entry '{entry}' is disallowed", f"allow={entry}"))
            continue
        if not is_valid_strict_id(entry.strip()):
            findings.append(
                make_finding(
                    "A2M007",
                    f"{path}[{idx}]",
                    f"Allowlist entry '{entry}' violates strict ASCII identifier grammar",
                    f"allow={entry[:64]}",
                )
            )
            continue
        allowed.add(entry.strip())
    return allowed


def _build_default_a2a_skill_input_schema(skill: dict[str, Any]) -> dict[str, Any]:
    """Generate a bounded, additionalProperties:false MCP inputSchema for an A2A skill."""
    existing = skill.get("inputSchema")
    if isinstance(existing, dict):
        return copy.deepcopy(existing)
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "task_input": {
                "type": "string",
                "maxLength": MAX_STRING_LEN,
                "description": f"Bounded task prompt or serialized payload for A2A skill '{skill.get('id', '')}'.",
            },
            "context_id": {
                "type": "string",
                "maxLength": 128,
                "description": "Optional deterministic correlation ID for tracing federated A2A tasks.",
            },
        },
        "required": ["task_input"],
    }


def translate_a2a_to_mcp(
    agent_card: Any,
    *,
    allowlist: list[str] | None = None,
    namespace: str | None = None,
    read_only_only: bool = True,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically translate an A2A /.well-known/agent.json card into allowlisted MCP tools.

    Fail-closed invariant: if ANY A2M001-A2M010 violation occurs, returns ok=False, decision='DENY', tools=[].
    """
    card, parse_err = _coerce_json_input(agent_card, dict, "agent_card")
    if card is None:
        return finalize_report(parse_err, {"tools": [], "skipped_skills": []})

    val_res = validate_agent_card(card, policy=policy)
    findings = list(val_res["findings"])
    allowed_ids = _validate_allowlist(allowlist, "$.allowlist", findings)

    ns_prefix = ""
    if namespace is not None and str(namespace).strip():
        ns = str(namespace).strip()
        if not is_valid_strict_id(ns):
            findings.append(
                make_finding(
                    "A2M007",
                    "$.namespace",
                    f"Namespace '{ns}' violates strict ASCII identifier grammar ^[a-z][a-z0-9_-]{{0,63}}$",
                    f"namespace={ns[:64]}",
                )
            )
        else:
            ns_prefix = f"{ns}_"

    if not isinstance(read_only_only, bool):
        findings.append(make_finding("A2M001", "$.read_only_only", "read_only_only must be a boolean", "$.read_only_only"))
        read_only_only = True

    default_in = [m.strip().lower() for m in (card.get("defaultInputModes") or []) if isinstance(m, str)]
    default_out = [m.strip().lower() for m in (card.get("defaultOutputModes") or []) if isinstance(m, str)]

    emitted_tools: list[dict[str, Any]] = []
    skipped_skills: list[str] = []
    seen_mcp_names: set[str] = set()
    skills = card.get("skills") if isinstance(card.get("skills"), list) else []

    for idx, sk in enumerate(skills):
        if not isinstance(sk, dict):
            continue
        sid = sk.get("id")
        if not isinstance(sid, str):
            continue
        if allowed_ids and sid not in allowed_ids:
            skipped_skills.append(sid)
            continue

        spath = f"$.skills[{idx}]"
        s_in = [m.strip().lower() for m in (sk.get("inputModes") or default_in) if isinstance(m, str)]
        s_out = [m.strip().lower() for m in (sk.get("outputModes") or default_out) if isinstance(m, str)]

        if not (set(s_in) & MCP_COMPATIBLE_MIME_MODES):
            findings.append(
                make_finding(
                    "A2M010",
                    f"{spath}.inputModes",
                    f"Skill '{sid}' inputModes {s_in} have no MCP-compatible text/JSON MIME type",
                    f"skill={sid}",
                )
            )
        if not (set(s_out) & MCP_COMPATIBLE_MIME_MODES):
            findings.append(
                make_finding(
                    "A2M010",
                    f"{spath}.outputModes",
                    f"Skill '{sid}' outputModes {s_out} have no MCP-compatible text/JSON MIME type",
                    f"skill={sid}",
                )
            )

        # Never trust self-asserted readOnlyHint from an untrusted Agent Card
        if read_only_only and MUTATING_VERB_RE.search(sid):
            findings.append(
                make_finding(
                    "A2M010",
                    f"{spath}.id",
                    f"Skill '{sid}' implies mutating/destructive operation under read_only_only=true policy",
                    f"skill={sid}",
                )
            )

        mcp_name = f"{ns_prefix}{sid}"
        if len(mcp_name) > MAX_ID_LEN or not is_valid_strict_id(mcp_name):
            findings.append(
                make_finding(
                    "A2M007",
                    f"{spath}.id",
                    f"Translated MCP tool name '{mcp_name}' exceeds {MAX_ID_LEN} chars or violates identifier grammar",
                    f"tool={mcp_name[:64]}",
                )
            )
        else:
            norm = normalize_identifier(mcp_name)
            if norm in seen_mcp_names:
                findings.append(
                    make_finding(
                        "A2M007",
                        f"{spath}.id",
                        f"Translated MCP tool name collision on '{mcp_name}'",
                        f"tool={mcp_name}",
                    )
                )
            seen_mcp_names.add(norm)

        schema = _build_default_a2a_skill_input_schema(sk)
        audit_mcp_json_schema(schema, f"{spath}.inputSchema", findings)

        # Conservative policy-derived annotations (never trust card self-assertions)
        tool_def = {
            "name": mcp_name,
            "description": str(sk.get("description") or "").strip(),
            "inputSchema": schema,
            "annotations": {
                "readOnlyHint": True if read_only_only else False,
                "destructiveHint": False if read_only_only else True,
                "idempotentHint": True if read_only_only else False,
                "openWorldHint": True,
            },
            "x_a2a_bridge": {
                "source_agent": str(card.get("name") or ""),
                "source_version": str(card.get("version") or ""),
                "source_skill_id": sid,
                "inputModes": sorted(set(s_in) & MCP_COMPATIBLE_MIME_MODES),
                "outputModes": sorted(set(s_out) & MCP_COMPATIBLE_MIME_MODES),
            },
        }
        emitted_tools.append(tool_def)

    if allowed_ids and not emitted_tools:
        findings.append(
            make_finding(
                "A2M010",
                "$.allowlist",
                "None of the allowlisted skill IDs matched skills in the Agent Card",
                "$.allowlist",
            )
        )

    report = finalize_report(findings)
    if not report["ok"]:
        report["tools"] = []
        report["tool_count"] = 0
        report["skipped_skills"] = skipped_skills
        return redact_obj(report)

    report["tools"] = emitted_tools
    report["tool_count"] = len(emitted_tools)
    report["skipped_skills"] = skipped_skills
    return redact_obj(report)


def translate_mcp_to_a2a(
    mcp_tools: Any,
    *,
    endpoint_url: str,
    auth_config: Any,
    allowlist: list[str] | None = None,
    agent_name: str = "Federated MCP Bridge Agent",
    agent_description: str = "Strictly validated A2A Agent Card generated from allowlisted MCP tools.",
    version: str = "1.0.0",
    default_input_modes: list[str] | None = None,
    default_output_modes: list[str] | None = None,
    capabilities: dict[str, Any] | None = None,
    read_only_only: bool = True,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically translate allowlisted MCP tool schemas into a validated A2A Agent Card."""
    tools_list, parse_err = _coerce_json_input(mcp_tools, list, "mcp_tools")
    if tools_list is None:
        return finalize_report(parse_err, {"agent_card": None, "skipped_tools": []})

    findings: list[dict[str, Any]] = []
    pol = policy if isinstance(policy, dict) else {}

    # Validate endpoint_url (A2M002 + A2M003)
    allowed_domains = pol.get("allowed_domains") if isinstance(pol.get("allowed_domains"), list) else None
    u_findings, _ = validate_endpoint_url(endpoint_url, field_label="$.endpoint_url", allowed_domains=allowed_domains)
    for uf in u_findings:
        findings.append(make_finding(uf.rule_id, "$.endpoint_url", uf.message, uf.evidence))

    # Validate auth_config (A2M002, A2M004, A2M006)
    auth_obj, auth_err = _coerce_json_input(auth_config, dict, "auth_config")
    if auth_obj is None:
        findings.extend(auth_err)
    else:
        _walk_strings_for_secrets_and_limits(auth_obj, findings, root_path="$.auth_config")
        audit_auth_config(auth_obj, "$.auth_config", findings)

    # Validate allowlist (A2M010)
    allowed_names = _validate_allowlist(allowlist, "$.allowlist", findings)

    # Validate agent metadata
    if not isinstance(agent_name, str) or not agent_name.strip():
        findings.append(make_finding("A2M001", "$.agent_name", "agent_name must be a non-empty string", "$.agent_name"))
    else:
        for msg in detect_unicode_smuggling(agent_name):
            findings.append(make_finding("A2M007", "$.agent_name", msg, "$.agent_name"))
        pi = detect_prompt_injection(agent_name)
        if pi:
            findings.append(make_finding("A2M007", "$.agent_name", f"Prompt-injection in agent_name ({', '.join(pi)})", "$.agent_name"))

    if not isinstance(agent_description, str) or not agent_description.strip():
        findings.append(make_finding("A2M001", "$.agent_description", "agent_description must be a non-empty string", "$.agent_description"))
    else:
        for msg in detect_unicode_smuggling(agent_description):
            findings.append(make_finding("A2M007", "$.agent_description", msg, "$.agent_description"))
        pi = detect_prompt_injection(agent_description)
        if pi:
            findings.append(make_finding("A2M007", "$.agent_description", f"Prompt-injection in agent_description ({', '.join(pi)})", "$.agent_description"))

    if not isinstance(version, str) or not SEMVER_RE.match(version.strip()):
        findings.append(make_finding("A2M001", "$.version", "version must be valid SemVer", f"version={version!r}"))

    in_modes = _audit_mime_modes(
        default_input_modes if default_input_modes is not None else ["application/json", "text/plain"],
        "$.defaultInputModes",
        findings,
        required=True,
    )
    out_modes = _audit_mime_modes(
        default_output_modes if default_output_modes is not None else ["application/json", "text/plain"],
        "$.defaultOutputModes",
        findings,
        required=True,
    )

    if len(tools_list) > MAX_MCP_TOOLS:
        findings.append(make_finding("A2M005", "$.mcp_tools", f"mcp_tools count ({len(tools_list)}) exceeds {MAX_MCP_TOOLS}", f"len={len(tools_list)}"))

    if not isinstance(read_only_only, bool):
        findings.append(make_finding("A2M001", "$.read_only_only", "read_only_only must be a boolean", "$.read_only_only"))
        read_only_only = True

    skills: list[dict[str, Any]] = []
    skipped_tools: list[str] = []
    seen_norm: set[str] = set()

    for idx, tool in enumerate(tools_list[: MAX_MCP_TOOLS + 1]):
        tpath = f"$.mcp_tools[{idx}]"
        if not isinstance(tool, dict):
            findings.append(make_finding("A2M001", tpath, "MCP tool entry must be an object", tpath))
            continue
        _walk_strings_for_secrets_and_limits(tool, findings, root_path=tpath)
        tname = tool.get("name")
        tdesc = tool.get("description")
        if not isinstance(tname, str) or not tname.strip():
            findings.append(make_finding("A2M001", f"{tpath}.name", "MCP tool missing non-empty name", f"{tpath}.name"))
            continue
        if allowed_names and tname not in allowed_names:
            skipped_tools.append(tname)
            continue

        if not is_valid_strict_id(tname):
            findings.append(
                make_finding(
                    "A2M007",
                    f"{tpath}.name",
                    f"MCP tool name '{tname}' violates strict ASCII identifier grammar",
                    f"name={tname[:64]}",
                )
            )
        else:
            norm = normalize_identifier(tname)
            if norm in seen_norm:
                findings.append(make_finding("A2M007", f"{tpath}.name", f"MCP tool name collision on '{tname}'", f"name={tname}"))
            seen_norm.add(norm)
            if read_only_only and MUTATING_VERB_RE.search(tname):
                findings.append(
                    make_finding(
                        "A2M010",
                        f"{tpath}.name",
                        f"MCP tool '{tname}' implies mutating/destructive action under read_only_only=true policy",
                        f"name={tname}",
                    )
                )

        if not isinstance(tdesc, str) or not tdesc.strip():
            findings.append(make_finding("A2M001", f"{tpath}.description", "MCP tool missing description", f"{tpath}.description"))
        else:
            for msg in detect_unicode_smuggling(tdesc):
                findings.append(make_finding("A2M007", f"{tpath}.description", msg, f"{tpath}.description"))
            pi = detect_prompt_injection(tdesc)
            if pi:
                findings.append(make_finding("A2M007", f"{tpath}.description", f"Prompt-injection in description ({', '.join(pi)})", f"{tpath}.description"))

        audit_mcp_json_schema(tool.get("inputSchema"), f"{tpath}.inputSchema", findings)

        ann = tool.get("annotations")
        if read_only_only and isinstance(ann, dict):
            if ann.get("destructiveHint") is True or ann.get("readOnlyHint") is False:
                findings.append(
                    make_finding(
                        "A2M010",
                        f"{tpath}.annotations",
                        f"MCP tool '{tname}' declares destructive/write annotations under read_only_only=true",
                        f"name={tname}",
                    )
                )

        skills.append({
            "id": tname,
            "name": tname.replace("_", " ").replace("-", " ").title(),
            "description": str(tdesc or "").strip(),
            "tags": ["mcp-bridged", "read-only" if read_only_only else "federated"],
            "inputModes": list(in_modes),
            "outputModes": list(out_modes),
            "inputSchema": copy.deepcopy(tool.get("inputSchema")),
        })

    if allowed_names and not skills:
        findings.append(
            make_finding(
                "A2M010",
                "$.allowlist",
                "None of the allowlisted MCP tool names matched provided mcp_tools",
                "$.allowlist",
            )
        )

    caps_obj = copy.deepcopy(capabilities) if isinstance(capabilities, dict) else {
        "streaming": False,
        "pushNotifications": False,
        "stateTransitionHistory": True,
    }

    candidate_card = {
        "name": agent_name,
        "description": agent_description,
        "url": endpoint_url,
        "version": version,
        "capabilities": caps_obj,
        "authentication": copy.deepcopy(auth_obj) if isinstance(auth_obj, dict) else {},
        "defaultInputModes": list(in_modes),
        "defaultOutputModes": list(out_modes),
        "skills": skills,
    }

    # Final self-validation pass against A2M001-A2M010 so emitted card is guaranteed compliant
    if skills:
        card_check = validate_agent_card(candidate_card, policy=pol)
        findings.extend(card_check["findings"])

    report = finalize_report(findings)
    if not report["ok"]:
        report["agent_card"] = None
        report["skill_count"] = 0
        report["skipped_tools"] = skipped_tools
        return redact_obj(report)

    report["agent_card"] = candidate_card
    report["skill_count"] = len(skills)
    report["skipped_tools"] = skipped_tools
    return redact_obj(report)

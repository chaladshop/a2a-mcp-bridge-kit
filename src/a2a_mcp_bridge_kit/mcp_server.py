"""Strictly read-only 5-tool JSON-RPC 2.0 stdio MCP server for a2a-mcp-bridge-kit.

Exposes 5 deterministic, offline, zero-filesystem-access tools:
  1. validate_agent_card
  2. translate_a2a_to_mcp
  3. translate_mcp_to_a2a
  4. audit_bridge_security
  5. plan_federated_task_route

Security invariants:
- Strictly fail-closed JSON-RPC 2.0 parser (-32700 parse, -32600 invalid request,
  -32601 unknown/mutating method, -32602 invalid/unknown params, -32603 sanitized internal error).
- Bounded line reading on stdin (MAX_RPC_LINE_BYTES = 512 KiB) prevents OOM DoS.
- Rejects duplicate JSON keys and NaN/Infinity constants in RPC payloads.
- Never opens local files or performs network/DNS I/O from MCP tool arguments.
- Every tool response passes through `redact_obj` so credentials never leak over stdout.
"""

from __future__ import annotations

import json
import math
import sys
from typing import Any

from . import __version__
from .limits import MAX_RPC_LINE_BYTES
from .router import plan_federated_task_route
from .rules import audit_bridge_security, validate_agent_card
from .safe_json import SafeJsonError, loads_safe_json
from .text_guard import redact_obj
from .translator import translate_a2a_to_mcp, translate_mcp_to_a2a

PROTOCOL_VERSION = "2024-11-05"

SERVER_INFO = {
    "name": "chaladshop-a2a-mcp-bridge-kit",
    "version": __version__,
}

_READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "validate_agent_card",
        "description": "Validate a Google A2A /.well-known/agent.json Agent Card deterministically against fail-closed security rules A2M001-A2M010 (schema, HTTPS/TLS, SSRF private-IP/metadata, scopes, DoS ceilings, exposed secrets, prompt injection, webhooks).",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "agent_card": {
                    "type": "object",
                    "description": "Inline Agent Card JSON object (filesystem paths are never opened).",
                },
                "agent_card_json": {
                    "type": "string",
                    "description": "Optional raw JSON string of an Agent Card for strict pre-parse validation.",
                },
                "policy": {
                    "type": "object",
                    "description": "Optional bridge policy object (e.g. {'allowed_domains': ['agents.example.com']}).",
                },
            },
            "required": [],
        },
    },
    {
        "name": "translate_a2a_to_mcp",
        "description": "Deterministically translate an allowlisted Google A2A Agent Card into strictly typed, read-only-bounded MCP tool definitions. Fails closed with tools=[] on any A2M001-A2M010 violation.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "agent_card": {"type": "object", "description": "Inline Agent Card JSON object."},
                "allowlist": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit non-empty allowlist of A2A skill IDs permitted for MCP exposure.",
                },
                "namespace": {"type": "string", "description": "Optional ASCII namespace prefix for emitted MCP tool names."},
                "read_only_only": {"type": "boolean", "description": "Block mutating/destructive skill IDs and enforce readOnlyHint=true (default true)."},
                "policy": {"type": "object", "description": "Optional bridge policy object."},
            },
            "required": ["agent_card", "allowlist"],
        },
    },
    {
        "name": "translate_mcp_to_a2a",
        "description": "Deterministically translate allowlisted MCP tool schemas into a compliant Google A2A /.well-known/agent.json Agent Card with strict HTTPS/SSRF, auth scope, and JSON Schema ($ref/additionalProperties) checks.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "mcp_tools": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Inline array of MCP tool definitions.",
                },
                "endpoint_url": {"type": "string", "description": "Public HTTPS A2A agent endpoint URL."},
                "auth_config": {
                    "type": "object",
                    "description": "A2A authentication/securitySchemes configuration object (no literal secrets).",
                },
                "allowlist": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit non-empty allowlist of MCP tool names to expose as A2A skills.",
                },
                "agent_name": {"type": "string", "description": "Human-readable A2A Agent name."},
                "agent_description": {"type": "string", "description": "Human-readable A2A Agent description."},
                "version": {"type": "string", "description": "SemVer version string (default '1.0.0')."},
                "default_input_modes": {"type": "array", "items": {"type": "string"}, "description": "Allowed input MIME types."},
                "default_output_modes": {"type": "array", "items": {"type": "string"}, "description": "Allowed output MIME types."},
                "capabilities": {"type": "object", "description": "Optional A2A capabilities object."},
                "read_only_only": {"type": "boolean", "description": "Block mutating/destructive tools (default true)."},
                "policy": {"type": "object", "description": "Optional bridge policy object."},
            },
            "required": ["mcp_tools", "endpoint_url", "auth_config", "allowlist"],
        },
    },
    {
        "name": "audit_bridge_security",
        "description": "Run unified deterministic security audit across A2A Agent Cards, MCP tools, and bridge configuration against fail-closed rules A2M001-A2M010 with automatic credential redaction (or explain a rule via explain_rule_id).",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "agent_cards": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional list of A2A Agent Cards.",
                },
                "mcp_tools": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional list of MCP tool definitions.",
                },
                "bridge_config": {
                    "type": "object",
                    "description": "Bridge configuration object (timeouts, max_hops, max_fanout, allowlist, tls, webhook).",
                },
                "explain_rule_id": {"type": "string", "description": "Optional rule ID (A2M001-A2M010) to explain."},
            },
        },
    },
    {
        "name": "plan_federated_task_route",
        "description": "Verify and plan a deterministic acyclic federated A2A multi-agent delegation route enforcing hop ceilings, fan-out amplification caps, critical-path deadline math, SSRF/auth checks, and per-hop MIME compatibility.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "agents": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "List of participating agent entries ({agent_id, agent_card, hop_timeout_ms?}).",
                },
                "edges": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "List of directed delegation edges ({from, to, timeout_ms?}).",
                },
                "budget": {"type": "object", "description": "Strict integer budget ({timeout_ms, max_hops, max_fanout, max_total_tasks?})."},
                "allowlist": {"type": "array", "items": {"type": "string"}, "description": "Explicit allowlist of permitted agent_id values."},
                "policy": {"type": "object", "description": "Optional bridge policy object."},
            },
            "required": ["agents", "edges", "budget", "allowlist"],
        },
    },
]

_TOOL_PARAM_KEYS: dict[str, frozenset[str]] = {
    t["name"]: frozenset(t["inputSchema"]["properties"].keys()) for t in TOOLS
}
_ALLOWED_TOOL_NAMES = frozenset(_TOOL_PARAM_KEYS.keys())


def _is_valid_rpc_id(val: Any) -> bool:
    if val is None or isinstance(val, str):
        return True
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Dispatch strictly read-only MCP tool calls with unknown-parameter rejection and redaction."""
    if name not in _ALLOWED_TOOL_NAMES:
        raise KeyError(f"Unknown or disallowed tool: {name}")

    unknown = sorted(set(arguments.keys()) - _TOOL_PARAM_KEYS[name])
    if unknown:
        raise ValueError(f"Unknown parameter(s) for {name}: {', '.join(unknown)}")

    if name == "validate_agent_card":
        if "agent_card" not in arguments and "agent_card_json" not in arguments:
            raise ValueError("Missing required parameter 'agent_card' or 'agent_card_json'")
        card_input = arguments["agent_card"] if "agent_card" in arguments else arguments["agent_card_json"]
        policy = arguments.get("policy")
        if policy is not None and not isinstance(policy, dict):
            raise ValueError("'policy' must be an object")
        return redact_obj(validate_agent_card(card_input, policy=policy))

    if name == "translate_a2a_to_mcp":
        if "agent_card" not in arguments or "allowlist" not in arguments:
            raise ValueError("Missing required parameters 'agent_card' and 'allowlist'")
        ro = arguments.get("read_only_only", True)
        if not isinstance(ro, bool):
            raise ValueError("'read_only_only' must be a boolean")
        ns = arguments.get("namespace")
        if ns is not None and not isinstance(ns, str):
            raise ValueError("'namespace' must be a string")
        policy = arguments.get("policy")
        if policy is not None and not isinstance(policy, dict):
            raise ValueError("'policy' must be an object")
        return redact_obj(
            translate_a2a_to_mcp(
                arguments["agent_card"],
                allowlist=arguments["allowlist"],
                namespace=ns,
                read_only_only=ro,
                policy=policy,
            )
        )

    if name == "translate_mcp_to_a2a":
        for req_k in ("mcp_tools", "endpoint_url", "auth_config", "allowlist"):
            if req_k not in arguments:
                raise ValueError(f"Missing required parameter '{req_k}'")
        if not isinstance(arguments["endpoint_url"], str):
            raise ValueError("'endpoint_url' must be a string")
        ro = arguments.get("read_only_only", True)
        if not isinstance(ro, bool):
            raise ValueError("'read_only_only' must be a boolean")
        return redact_obj(
            translate_mcp_to_a2a(
                arguments["mcp_tools"],
                endpoint_url=arguments["endpoint_url"],
                auth_config=arguments["auth_config"],
                allowlist=arguments["allowlist"],
                agent_name=str(arguments.get("agent_name") or "Federated MCP Bridge Agent"),
                agent_description=str(arguments.get("agent_description") or "Strictly validated A2A Agent Card generated from allowlisted MCP tools."),
                version=str(arguments.get("version") or "1.0.0"),
                default_input_modes=arguments.get("default_input_modes"),
                default_output_modes=arguments.get("default_output_modes"),
                capabilities=arguments.get("capabilities"),
                read_only_only=ro,
                policy=arguments.get("policy") if isinstance(arguments.get("policy"), dict) else None,
            )
        )

    if name == "audit_bridge_security":
        explain_id = arguments.get("explain_rule_id")
        if explain_id is not None and not isinstance(explain_id, str):
            raise ValueError("'explain_rule_id' must be a string")
        return redact_obj(
            audit_bridge_security(
                agent_cards=arguments.get("agent_cards"),
                mcp_tools=arguments.get("mcp_tools"),
                bridge_config=arguments.get("bridge_config"),
                explain_rule_id=explain_id,
            )
        )

    if name == "plan_federated_task_route":
        for req_k in ("agents", "edges", "budget", "allowlist"):
            if req_k not in arguments:
                raise ValueError(f"Missing required parameter '{req_k}'")
        policy = arguments.get("policy")
        if policy is not None and not isinstance(policy, dict):
            raise ValueError("'policy' must be an object")
        return redact_obj(
            plan_federated_task_route(
                arguments["agents"],
                arguments["edges"],
                budget=arguments["budget"],
                allowlist=arguments["allowlist"],
                policy=policy,
            )
        )

    raise KeyError(f"Unknown tool: {name}")


def handle_rpc_request(req: Any) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request and return response dict (or None for valid notifications)."""
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    if req.get("jsonrpc") != "2.0":
        safe_id = req.get("id") if _is_valid_rpc_id(req.get("id")) else None
        return {"jsonrpc": "2.0", "id": safe_id, "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"}}

    is_notification = "id" not in req
    req_id = req.get("id")
    if not is_notification and not _is_valid_rpc_id(req_id):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: invalid id type"}}

    method = req.get("method")
    if not isinstance(method, str) or not method:
        return {
            "jsonrpc": "2.0",
            "id": None if is_notification else req_id,
            "error": {"code": -32600, "message": "Invalid Request: method must be a non-empty string"},
        }

    raw_params = req.get("params")
    if raw_params is not None and not isinstance(raw_params, dict):
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: params must be an object"}}
    params: dict[str, Any] = raw_params or {}

    if is_notification:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        t_name = params.get("name")
        t_args = params.get("arguments", {})
        if not isinstance(t_name, str) or not t_name:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: missing tool name"}}
        if not isinstance(t_args, dict):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: arguments must be an object"}}
        if t_name not in _ALLOWED_TOOL_NAMES:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {t_name}"}}
        try:
            result = handle_tool_call(t_name, t_args)
        except ValueError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Invalid params: {exc}"}}
        except Exception:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": "Internal error while executing tool"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
                "isError": not bool(result.get("ok", True)),
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """Run bounded newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout."""
    buf_in = sys.stdin.buffer
    while True:
        chunk = buf_in.readline(MAX_RPC_LINE_BYTES + 1)
        if not chunk:
            break
        if len(chunk) > MAX_RPC_LINE_BYTES and not chunk.endswith(b"\n"):
            while True:
                discard = buf_in.readline(65536)
                if not discard or discard.endswith(b"\n"):
                    break
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request exceeds 512 KiB limit"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        try:
            line = chunk.decode("utf-8").strip()
        except UnicodeDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid UTF-8"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        if not line:
            continue
        try:
            req = loads_safe_json(line, max_bytes=MAX_RPC_LINE_BYTES)
        except SafeJsonError as exc:
            code = -32600 if exc.rule_id == "A2M005" else -32700
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0

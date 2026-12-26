"""Deterministic fail-closed security rule catalog and auditor (A2M001-A2M010)."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .limits import (
    MAX_EXAMPLES_PER_SKILL,
    MAX_FANOUT,
    MAX_HOPS,
    MAX_MCP_TOOLS,
    MAX_NAME_LEN,
    MAX_SKILLS,
    MAX_STRING_LEN,
    MAX_TAGS_PER_SKILL,
    MAX_TIMEOUT_MS,
    MAX_TOTAL_TASKS,
    MAX_WEBHOOK_SKEW_SECONDS,
)
from .net_guard import validate_endpoint_url
from .safe_json import SafeJsonError, check_ast_limits, is_strict_int, loads_safe_json
from .text_guard import (
    REDACTED_TOKEN,
    detect_prompt_injection,
    detect_secrets_in_text,
    detect_unicode_smuggling,
    is_valid_strict_id,
    normalize_identifier,
    redact_obj,
)

SEMVER_RE = re.compile(r"\A[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")
MIME_RE = re.compile(r"\A[a-z0-9!#$&^_.+-]{1,64}/[a-z0-9!#$&^_.+-]{1,64}\Z")

UNSAFE_MIME_MODES = frozenset({
    "text/html",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "application/x-sh",
    "application/x-shellscript",
    "application/x-executable",
    "application/x-msdownload",
    "application/octet-stream",
    "*/*",
})

MCP_COMPATIBLE_MIME_MODES = frozenset({
    "application/json",
    "text/plain",
    "text/markdown",
    "application/ld+json",
    "application/problem+json",
})

WEAK_AUTH_SCHEMES = frozenset({"none", "anonymous", "basic", "digest", "plaintext"})
WILDCARD_SCOPE_TOKENS = frozenset({"*", "all", "admin", "root", "superuser", "full_access"})
ALLOWED_SIGNING_ALGS = frozenset({"HMAC-SHA256", "ED25519", "ES256", "RS256"})
WEAK_TLS_VERSIONS = frozenset({"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "1.0", "1.1"})
WEAK_CIPHER_TOKENS = ("NULL", "EXPORT", "RC4", "DES", "3DES", "MD5", "ANULL")
MUTATING_VERB_RE = re.compile(
    r"(?:^|[_-])(delete|drop|destroy|exec|execute|shell|write|update|patch|mutate|transfer|refund|charge|sudo|rm|kill|shutdown|deploy)(?:$|[_-])",
    re.I,
)

RULES_CATALOG: dict[str, dict[str, Any]] = {
    "A2M001": {
        "rule_id": "A2M001",
        "title": "Invalid /.well-known/agent.json Schema",
        "severity": "CRITICAL",
        "fail_closed": True,
        "cwe": "CWE-20",
        "summary": "Agent Card or MCP payload violates required Google A2A /.well-known/agent.json schema, contains duplicate JSON keys, non-RFC-8259 constants (NaN/Infinity), or strict type confusion.",
        "remediation": "Provide a valid JSON object with name, description, url, semver version, capabilities object, defaultInputModes/defaultOutputModes MIME lists, and a non-empty skills array with unique id/name/description.",
    },
    "A2M002": {
        "rule_id": "A2M002",
        "title": "Missing Authentication or Unencrypted/Weak TLS Transport",
        "severity": "CRITICAL",
        "fail_closed": True,
        "cwe": "CWE-319",
        "summary": "Agent endpoint, auth metadata, or bridge transport uses plaintext HTTP/non-HTTPS, omits authentication/securitySchemes, disables TLS verification, or allows TLS < 1.2 / weak ciphers.",
        "remediation": "Enforce https:// with TLS >= 1.2, verify_tls=true, and explicit non-anonymous authentication (OAuth2, mTLS, or scoped Bearer JWT).",
    },
    "A2M003": {
        "rule_id": "A2M003",
        "title": "SSRF Private-IP, Loopback, Link-Local, or Cloud Metadata Endpoint",
        "severity": "CRITICAL",
        "fail_closed": True,
        "cwe": "CWE-918",
        "summary": "Endpoint or callback URL targets a loopback, RFC1918 private IP, link-local/cloud metadata address (169.254.169.254, fd00:ec2::254, 100.100.100.200, metadata.google.internal), obfuscated IPv4/IPv6-mapped literal, userinfo@, or internal hostname.",
        "remediation": "Pin all A2A and webhook URLs to public HTTPS hostnames with explicit domain allowlists and block raw IP literals, userinfo@, and internal suffixes.",
    },
    "A2M004": {
        "rule_id": "A2M004",
        "title": "Wildcard Scopes or Overly Permissive Auth Scheme",
        "severity": "HIGH",
        "fail_closed": True,
        "cwe": "CWE-269",
        "summary": "Authentication config grants wildcard scopes (*, read:*, tools:*), admin/root scopes, empty scopes, deprecated OAuth2 implicit/password flows, or API keys in query/cookie.",
        "remediation": "Restrict authentication to least-privilege explicit scopes using OAuth2 clientCredentials/authorizationCode+PKCE, mTLS, or scoped Bearer JWTs.",
    },
    "A2M005": {
        "rule_id": "A2M005",
        "title": "Unbounded Payload, Recursion Bomb, or Oversized Array DoS",
        "severity": "HIGH",
        "fail_closed": True,
        "cwe": "CWE-400",
        "summary": "Payload exceeds byte/depth/node/skill/tool/string ceilings or defines unbounded MCP JSON Schema string/array parameters without maxLength/maxItems.",
        "remediation": "Enforce hard size, nesting depth, array cardinality, and JSON Schema maxLength/maxItems bounds before translation or federation.",
    },
    "A2M006": {
        "rule_id": "A2M006",
        "title": "Exposed Bearer Token, JWT, API Key, or Private Key in Agent Card/Config",
        "severity": "CRITICAL",
        "fail_closed": True,
        "cwe": "CWE-798",
        "summary": "Hardcoded credentials, Bearer/Basic tokens, JWTs, vendor API keys, URL query secrets, or PEM private keys appear in /.well-known/agent.json or bridge configuration.",
        "remediation": "Remove all literal secrets from Agent Cards and MCP configs; inject short-lived tokens exclusively via secure runtime secret stores.",
    },
    "A2M007": {
        "rule_id": "A2M007",
        "title": "Unsafe Skill/Tool Identifier, Unicode Smuggling, or Prompt-Injection Payload",
        "severity": "HIGH",
        "fail_closed": True,
        "cwe": "CWE-74",
        "summary": "Skill/tool identifier violates strict ASCII grammar or collides after normalization, or text fields contain BiDi overrides, invisible Unicode tags, zero-width obfuscation, or prompt-injection imperatives.",
        "remediation": "Use unique ASCII identifiers matching ^[a-z][a-z0-9_-]{0,63}$ and sanitize descriptions/examples to strip control characters and instruction-override text.",
    },
    "A2M008": {
        "rule_id": "A2M008",
        "title": "Unsafe Push-Notification/Callback Webhook or Missing Signature Verification",
        "severity": "CRITICAL",
        "fail_closed": True,
        "cwe": "CWE-345",
        "summary": "Push-notification or webhook callback omits HTTPS/SSRF validation, explicit cryptographic signature verification (HMAC-SHA256/Ed25519/ES256/RS256), replay timestamp window, or domain allowlist.",
        "remediation": "Require HTTPS public allowlisted callback domains, strong cryptographic signatures, and timestamp replay window <= 300 seconds.",
    },
    "A2M009": {
        "rule_id": "A2M009",
        "title": "Missing Task Timeout, Delegation Hop-Limit, Cycle, or Amplification DoS",
        "severity": "HIGH",
        "fail_closed": True,
        "cwe": "CWE-835",
        "summary": "Bridge or federated route omits or exceeds bounded timeout_ms/max_hops/max_fanout/max_total_tasks, contains a delegation cycle, or exceeds parent deadline.",
        "remediation": "Configure strict integer timeout_ms (<= 300000), max_hops (<= 5), max_fanout (<= 8), acyclic DAG edges, and critical-path latency <= deadline.",
    },
    "A2M010": {
        "rule_id": "A2M010",
        "title": "MIME Mode Mismatch, Schema Smuggling ($ref), or Missing Read-Only/Allowlist Boundary",
        "severity": "HIGH",
        "fail_closed": True,
        "cwe": "CWE-863",
        "summary": "Bridge translation/routing lacks an explicit non-empty skill/tool allowlist, uses active/incompatible MIME modes, embeds external $ref or additionalProperties:true in schemas, or violates read-only policy.",
        "remediation": "Provide an explicit allowlist, restrict MIME modes to safe JSON/text types, set additionalProperties:false with zero $ref, and enforce read-only policy boundaries.",
    },
}

_SEVERITY_WEIGHTS = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 5, "LOW": 2}


def explain_rule(rule_id: str) -> dict[str, Any]:
    """Return deterministic metadata for a single A2M001-A2M010 rule."""
    rid = (rule_id or "").strip().upper()
    if rid not in RULES_CATALOG:
        return {
            "ok": False,
            "error": f"Unknown rule_id '{rule_id}'. Valid rules: {', '.join(sorted(RULES_CATALOG))}",
        }
    return {"ok": True, "rule": dict(RULES_CATALOG[rid])}


def make_finding(rule_id: str, path: str, detail: str, evidence: str = "") -> dict[str, Any]:
    """Construct a redacted deterministic finding dictionary."""
    meta = RULES_CATALOG[rule_id]
    safe_evidence = REDACTED_TOKEN if rule_id == "A2M006" else str(evidence or path)
    return redact_obj({
        "rule_id": rule_id,
        "severity": meta["severity"],
        "fail_closed": meta["fail_closed"],
        "cwe": meta["cwe"],
        "title": meta["title"],
        "path": path,
        "detail": detail,
        "evidence": safe_evidence,
        "remediation": meta["remediation"],
    })


def finalize_report(findings: list[dict[str, Any]], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Deterministically deduplicate, sort, score, and redact an audit report."""
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for f in findings:
        key = (f["rule_id"], f["path"], f["detail"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    deduped.sort(key=lambda x: (x["rule_id"], x["path"], x["detail"]))
    crit = sum(1 for f in deduped if f["severity"] == "CRITICAL")
    high = sum(1 for f in deduped if f["severity"] == "HIGH")
    med = sum(1 for f in deduped if f["severity"] == "MEDIUM")
    low = sum(1 for f in deduped if f["severity"] == "LOW")
    fail_closed_hits = sum(1 for f in deduped if f.get("fail_closed", True))

    penalty = sum(_SEVERITY_WEIGHTS.get(f["severity"], 5) for f in deduped)
    score = max(0, 100 - penalty)
    ok = fail_closed_hits == 0
    if crit > 0:
        risk_level = "CRITICAL"
    elif high > 0:
        risk_level = "HIGH"
    elif med > 0:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    report: dict[str, Any] = {
        "ok": ok,
        "decision": "PASS" if ok else "DENY",
        "score": score,
        "risk_level": risk_level,
        "finding_count": len(deduped),
        "summary": {
            "CRITICAL": crit,
            "HIGH": high,
            "MEDIUM": med,
            "LOW": low,
            "fail_closed_violations": fail_closed_hits,
        },
        "findings": deduped,
    }
    if extra:
        report.update(extra)
    return redact_obj(report)


def _walk_strings_for_secrets_and_limits(
    obj: Any,
    findings: list[dict[str, Any]],
    root_path: str = "$",
) -> None:
    """Iteratively inspect every string/key in an object for A2M005 string limits and A2M006 secrets."""
    stack: list[tuple[Any, str, str]] = [(obj, root_path, "")]
    while stack:
        current, path, key_hint = stack.pop()
        if isinstance(current, dict):
            for k, v in current.items():
                if not isinstance(k, str):
                    findings.append(make_finding("A2M001", path, "Non-string object key encountered", path))
                    continue
                child_path = f"{path}.{k}"
                key_secrets = detect_secrets_in_text(k)
                if key_secrets:
                    findings.append(
                        make_finding(
                            "A2M006",
                            child_path,
                            f"Exposed secret detected in object key ({', '.join(key_secrets)})",
                            REDACTED_TOKEN,
                        )
                    )
                stack.append((v, child_path, k))
        elif isinstance(current, list):
            for idx, item in enumerate(current):
                stack.append((item, f"{path}[{idx}]", key_hint))
        elif isinstance(current, str):
            if len(current) > MAX_STRING_LEN:
                findings.append(
                    make_finding(
                        "A2M005",
                        path,
                        f"String field length ({len(current)}) exceeds {MAX_STRING_LEN} character limit",
                        f"len={len(current)}",
                    )
                )
            sec_hits = detect_secrets_in_text(current, key_hint=key_hint)
            if sec_hits:
                findings.append(
                    make_finding(
                        "A2M006",
                        path,
                        f"Exposed credential/secret pattern detected ({', '.join(sec_hits)})",
                        REDACTED_TOKEN,
                    )
                )


def audit_auth_config(auth_obj: Any, path: str, findings: list[dict[str, Any]]) -> None:
    """Validate A2A authentication / securitySchemes blocks against A2M002, A2M003, A2M004, A2M006."""
    if not isinstance(auth_obj, dict) or not auth_obj:
        findings.append(
            make_finding(
                "A2M002",
                path,
                "Missing or empty authentication/securitySchemes configuration (anonymous access disallowed)",
                path,
            )
        )
        return

    # Check A2A v0.2 style {"schemes": [...], "credentials": ..., "scopes": [...]}
    schemes_raw = auth_obj.get("schemes")
    security_schemes = auth_obj.get("securitySchemes")
    has_scheme_def = False

    if schemes_raw is not None:
        has_scheme_def = True
        if not isinstance(schemes_raw, list) or not schemes_raw:
            findings.append(make_finding("A2M002", f"{path}.schemes", "authentication.schemes must be a non-empty list", f"{path}.schemes"))
        else:
            for idx, sch in enumerate(schemes_raw):
                spath = f"{path}.schemes[{idx}]"
                if not isinstance(sch, str) or not sch.strip():
                    findings.append(make_finding("A2M002", spath, "Empty or non-string authentication scheme", spath))
                    continue
                low = sch.strip().lower()
                if low in WEAK_AUTH_SCHEMES:
                    rule = "A2M002" if low in {"none", "anonymous"} else "A2M004"
                    findings.append(make_finding(rule, spath, f"Weak or unauthenticated scheme '{sch}' disallowed", f"scheme={sch}"))
                elif "*" in low or low in WILDCARD_SCOPE_TOKENS:
                    findings.append(make_finding("A2M004", spath, f"Overly permissive scheme '{sch}' disallowed", f"scheme={sch}"))

    # Check credentials field inside authentication (A2A cards must NOT embed live credentials)
    creds = auth_obj.get("credentials")
    if creds is not None and creds != "":
        if isinstance(creds, str):
            findings.append(
                make_finding(
                    "A2M006",
                    f"{path}.credentials",
                    "Literal credentials embedded inside Agent Card authentication.credentials",
                    REDACTED_TOKEN,
                )
            )
        else:
            findings.append(
                make_finding(
                    "A2M006",
                    f"{path}.credentials",
                    "Non-empty authentication.credentials block embedded in Agent Card",
                    REDACTED_TOKEN,
                )
            )

    # Check scopes list if present directly
    if "scopes" in auth_obj:
        _audit_scopes(auth_obj.get("scopes"), f"{path}.scopes", findings)

    # Check OAuth / JWKS / token URLs if present
    for url_key in ("tokenUrl", "authorizationUrl", "jwksUri", "issuerUrl", "openIdConnectUrl"):
        if url_key in auth_obj and auth_obj[url_key] is not None:
            u_findings, _ = validate_endpoint_url(auth_obj[url_key], field_label=f"{path}.{url_key}")
            for uf in u_findings:
                findings.append(make_finding(uf.rule_id, f"{path}.{url_key}", uf.message, uf.evidence))

    # OpenAPI/A2A securitySchemes map
    scheme_map = security_schemes if isinstance(security_schemes, dict) else None
    if scheme_map is None and not has_scheme_def:
        # Support passing securitySchemes directly as auth_obj (e.g. {"oauth2": {"type": "oauth2", ...}})
        if any(isinstance(v, dict) and "type" in v for v in auth_obj.values()):
            scheme_map = auth_obj

    if scheme_map is not None:
        has_scheme_def = True
        if not scheme_map:
            findings.append(make_finding("A2M002", path, "securitySchemes object is empty", path))
        for sname, sdef in scheme_map.items():
            spath = f"{path}.{sname}"
            if not isinstance(sdef, dict):
                findings.append(make_finding("A2M002", spath, "Security scheme definition must be an object", spath))
                continue
            stype = str(sdef.get("type") or "").strip().lower()
            sscheme = str(sdef.get("scheme") or "").strip().lower()
            if stype in {"", "none", "anonymous"} or sscheme in {"none", "anonymous"}:
                findings.append(make_finding("A2M002", spath, "Unauthenticated/none security scheme disallowed", spath))
            elif sscheme in {"basic", "digest"}:
                findings.append(make_finding("A2M004", spath, f"Weak HTTP auth scheme '{sscheme}' disallowed", f"scheme={sscheme}"))
            elif stype == "apikey":
                loc = str(sdef.get("in") or "").strip().lower()
                if loc in {"query", "cookie", ""}:
                    findings.append(
                        make_finding(
                            "A2M004",
                            f"{spath}.in",
                            f"API key transmission in '{loc or 'unspecified'}' is insecure (use header or OAuth2/mTLS)",
                            f"in={loc or 'missing'}",
                        )
                    )
            elif stype == "oauth2":
                flows = sdef.get("flows")
                if not isinstance(flows, dict) or not flows:
                    findings.append(make_finding("A2M004", f"{spath}.flows", "OAuth2 security scheme missing flows", spath))
                else:
                    for fname, fobj in flows.items():
                        fpath = f"{spath}.flows.{fname}"
                        if fname.lower() in {"implicit", "password"}:
                            findings.append(
                                make_finding(
                                    "A2M004",
                                    fpath,
                                    f"Deprecated OAuth2 flow '{fname}' disallowed (use clientCredentials or authorizationCode+PKCE)",
                                    f"flow={fname}",
                                )
                            )
                        if isinstance(fobj, dict):
                            for uk in ("tokenUrl", "authorizationUrl", "refreshUrl"):
                                if uk in fobj and fobj[uk] is not None:
                                    u_findings, _ = validate_endpoint_url(fobj[uk], field_label=f"{fpath}.{uk}")
                                    for uf in u_findings:
                                        findings.append(make_finding(uf.rule_id, f"{fpath}.{uk}", uf.message, uf.evidence))
                            _audit_scopes(fobj.get("scopes"), f"{fpath}.scopes", findings)
            for uk in ("openIdConnectUrl", "jwksUri", "tokenUrl", "authorizationUrl"):
                if uk in sdef and sdef[uk] is not None:
                    u_findings, _ = validate_endpoint_url(sdef[uk], field_label=f"{spath}.{uk}")
                    for uf in u_findings:
                        findings.append(make_finding(uf.rule_id, f"{spath}.{uk}", uf.message, uf.evidence))
            if "scopes" in sdef:
                _audit_scopes(sdef.get("scopes"), f"{spath}.scopes", findings)

    if not has_scheme_def:
        findings.append(
            make_finding(
                "A2M002",
                path,
                "Authentication block declares neither schemes nor securitySchemes",
                path,
            )
        )


def _audit_scopes(scopes: Any, path: str, findings: list[dict[str, Any]]) -> None:
    if scopes is None:
        findings.append(make_finding("A2M004", path, "OAuth2/auth scopes are missing (explicit least-privilege scopes required)", path))
        return
    scope_keys: list[str] = []
    if isinstance(scopes, dict):
        scope_keys = [str(k) for k in scopes.keys()]
    elif isinstance(scopes, list):
        scope_keys = [str(x) for x in scopes]
    else:
        findings.append(make_finding("A2M004", path, "Scopes must be a non-empty list or object map", path))
        return

    if not scope_keys:
        findings.append(make_finding("A2M004", path, "Empty scopes list is disallowed (declare explicit least-privilege scopes)", path))
        return

    for sc in scope_keys:
        low = sc.strip().lower()
        if not low or "*" in low or low in WILDCARD_SCOPE_TOKENS or low.endswith(":all") or low.endswith(".*"):
            findings.append(
                make_finding(
                    "A2M004",
                    path,
                    f"Wildcard or overly broad auth scope '{sc}' disallowed",
                    f"scope={sc}",
                )
            )


def audit_webhook_config(
    webhook_cfg: Any,
    path: str,
    findings: list[dict[str, Any]],
) -> None:
    """Validate push-notification / callback webhook configuration against A2M008 (+ A2M002/A2M003)."""
    if not isinstance(webhook_cfg, dict):
        findings.append(
            make_finding(
                "A2M008",
                path,
                "Push notifications enabled without a valid pushNotificationConfig/webhook object",
                path,
            )
        )
        return

    allowed_domains = webhook_cfg.get("allowedDomains")
    if not isinstance(allowed_domains, list) or not [d for d in allowed_domains if isinstance(d, str) and d.strip()]:
        findings.append(
            make_finding(
                "A2M008",
                f"{path}.allowedDomains",
                "Webhook config missing explicit non-empty callback domain allowlist (allowedDomains)",
                f"{path}.allowedDomains",
            )
        )
        dom_arg: list[str] | None = None
    else:
        if any("*" in str(d) for d in allowed_domains):
            findings.append(
                make_finding(
                    "A2M008",
                    f"{path}.allowedDomains",
                    "Wildcard '*' domain in webhook allowedDomains is disallowed",
                    f"{path}.allowedDomains",
                )
            )
        dom_arg = [str(d) for d in allowed_domains]

    cb_url = webhook_cfg.get("callbackUrl") or webhook_cfg.get("url")
    if cb_url is not None:
        u_findings, _ = validate_endpoint_url(cb_url, field_label=f"{path}.callbackUrl", allowed_domains=dom_arg)
        for uf in u_findings:
            findings.append(make_finding(uf.rule_id, f"{path}.callbackUrl", uf.message, uf.evidence))
    else:
        findings.append(
            make_finding(
                "A2M008",
                f"{path}.callbackUrl",
                "Webhook config missing callbackUrl",
                f"{path}.callbackUrl",
            )
        )

    sig_header = webhook_cfg.get("signatureHeader")
    signing_alg = str(webhook_cfg.get("signingAlg") or "").strip().upper()
    if not isinstance(sig_header, str) or not sig_header.strip():
        findings.append(
            make_finding(
                "A2M008",
                f"{path}.signatureHeader",
                "Webhook config missing signatureHeader for cryptographic verification",
                f"{path}.signatureHeader",
            )
        )
    if signing_alg not in ALLOWED_SIGNING_ALGS:
        findings.append(
            make_finding(
                "A2M008",
                f"{path}.signingAlg",
                f"Webhook signingAlg '{signing_alg or 'missing'}' must be one of {sorted(ALLOWED_SIGNING_ALGS)}",
                f"signingAlg={signing_alg or 'missing'}",
            )
        )

    ts_header = webhook_cfg.get("timestampHeader")
    max_skew = webhook_cfg.get("maxSkewSeconds")
    if not isinstance(ts_header, str) or not ts_header.strip():
        findings.append(
            make_finding(
                "A2M008",
                f"{path}.timestampHeader",
                "Webhook config missing timestampHeader for replay protection",
                f"{path}.timestampHeader",
            )
        )
    if not is_strict_int(max_skew) or max_skew <= 0 or max_skew > MAX_WEBHOOK_SKEW_SECONDS:
        findings.append(
            make_finding(
                "A2M008",
                f"{path}.maxSkewSeconds",
                f"Webhook maxSkewSeconds must be a strict integer in 1..{MAX_WEBHOOK_SKEW_SECONDS}",
                f"maxSkewSeconds={max_skew!r}",
            )
        )


def audit_mcp_json_schema(schema: Any, path: str, findings: list[dict[str, Any]]) -> None:
    """Iteratively validate an MCP inputSchema for $ref smuggling, additionalProperties, and unbounded fields."""
    if not isinstance(schema, dict):
        findings.append(make_finding("A2M001", path, "MCP inputSchema must be a JSON Schema object", path))
        return
    if schema.get("type") != "object":
        findings.append(make_finding("A2M001", f"{path}.type", "Top-level MCP inputSchema.type must be 'object'", f"{path}.type"))

    stack: list[tuple[dict[str, Any], str]] = [(schema, path)]
    while stack:
        node, npath = stack.pop()
        for forbidden_key in ("$ref", "$dynamicRef", "$recursiveRef"):
            if forbidden_key in node:
                findings.append(
                    make_finding(
                        "A2M010",
                        f"{npath}.{forbidden_key}",
                        f"External/dynamic JSON Schema reference '{forbidden_key}' disallowed in bridge schemas",
                        f"{npath}.{forbidden_key}",
                    )
                )
        if "$id" in node and isinstance(node["$id"], str) and ("://" in node["$id"] or node["$id"].startswith("file:")):
            findings.append(
                make_finding(
                    "A2M010",
                    f"{npath}.$id",
                    "External URI in JSON Schema $id is disallowed",
                    f"{npath}.$id",
                )
            )
        if "externalDocs" in node and isinstance(node["externalDocs"], dict) and "url" in node["externalDocs"]:
            u_findings, _ = validate_endpoint_url(node["externalDocs"]["url"], field_label=f"{npath}.externalDocs.url")
            for uf in u_findings:
                findings.append(make_finding(uf.rule_id, f"{npath}.externalDocs.url", uf.message, uf.evidence))

        ntype = node.get("type")
        if ntype == "object":
            if node.get("additionalProperties") is not False:
                findings.append(
                    make_finding(
                        "A2M010",
                        f"{npath}.additionalProperties",
                        "Object schema must explicitly set additionalProperties: false to block parameter smuggling",
                        f"{npath}.additionalProperties",
                    )
                )
            props = node.get("properties")
            if isinstance(props, dict):
                for pk, pv in props.items():
                    if isinstance(pv, dict):
                        stack.append((pv, f"{npath}.properties.{pk}"))
                    else:
                        findings.append(make_finding("A2M001", f"{npath}.properties.{pk}", "Property schema must be an object", pk))
        elif ntype == "string":
            ml = node.get("maxLength")
            enum_vals = node.get("enum")
            if enum_vals is None and (not is_strict_int(ml) or ml <= 0 or ml > MAX_STRING_LEN):
                findings.append(
                    make_finding(
                        "A2M005",
                        f"{npath}.maxLength",
                        f"String parameter schema requires bounded integer maxLength (1..{MAX_STRING_LEN}) or explicit enum",
                        f"{npath}.maxLength",
                    )
                )
        elif ntype == "array":
            mi = node.get("maxItems")
            if not is_strict_int(mi) or mi <= 0 or mi > 100:
                findings.append(
                    make_finding(
                        "A2M005",
                        f"{npath}.maxItems",
                        "Array parameter schema requires bounded integer maxItems (1..100)",
                        f"{npath}.maxItems",
                    )
                )
            items = node.get("items")
            if isinstance(items, dict):
                stack.append((items, f"{npath}.items"))

        # Check descriptions and defaults for prompt injection / Unicode smuggling
        for text_key in ("description", "title", "default"):
            tv = node.get(text_key)
            if isinstance(tv, str):
                u_issues = detect_unicode_smuggling(tv)
                if u_issues:
                    findings.append(make_finding("A2M007", f"{npath}.{text_key}", "; ".join(u_issues), f"{npath}.{text_key}"))
                pi_hits = detect_prompt_injection(tv)
                if pi_hits:
                    findings.append(
                        make_finding(
                            "A2M007",
                            f"{npath}.{text_key}",
                            f"Prompt-injection payload detected in schema field ({', '.join(pi_hits)})",
                            f"{npath}.{text_key}",
                        )
                    )


def _audit_mime_modes(modes: Any, path: str, findings: list[dict[str, Any]], *, required: bool = True) -> list[str]:
    if modes is None:
        if required:
            findings.append(make_finding("A2M001", path, f"Missing required MIME mode list '{path}'", path))
        return []
    if not isinstance(modes, list) or (required and not modes):
        findings.append(make_finding("A2M001", path, f"'{path}' must be a non-empty list of MIME strings", path))
        return []
    clean: list[str] = []
    for idx, m in enumerate(modes):
        mpath = f"{path}[{idx}]"
        if not isinstance(m, str) or not m.strip():
            findings.append(make_finding("A2M001", mpath, "MIME mode must be a non-empty string", mpath))
            continue
        low = m.strip().lower()
        if low in UNSAFE_MIME_MODES:
            findings.append(make_finding("A2M010", mpath, f"Unsafe active/wildcard MIME mode '{low}' disallowed", f"mode={low}"))
            continue
        if not MIME_RE.match(low):
            findings.append(make_finding("A2M001", mpath, f"Malformed MIME media type '{m}'", mpath))
            continue
        clean.append(low)
    return clean


def _coerce_json_input(raw_or_obj: Any, expected_type: type, label: str) -> tuple[Any | None, list[dict[str, Any]]]:
    """Parse raw JSON string/bytes safely or validate pre-parsed Python object against AST limits."""
    if isinstance(raw_or_obj, (str, bytes)):
        try:
            parsed = loads_safe_json(raw_or_obj)
        except SafeJsonError as exc:
            return None, [make_finding(exc.rule_id, "$", f"{label}: {exc}", label)]
    else:
        try:
            check_ast_limits(raw_or_obj)
        except SafeJsonError as exc:
            return None, [make_finding(exc.rule_id, "$", f"{label}: {exc}", label)]
        parsed = raw_or_obj

    if not isinstance(parsed, expected_type):
        return None, [
            make_finding(
                "A2M001",
                "$",
                f"{label} must be a JSON {expected_type.__name__}",
                label,
            )
        ]
    return parsed, []


def validate_agent_card(
    agent_card: Any,
    *,
    policy: dict[str, Any] | None = None,
    root_path: str = "$",
) -> dict[str, Any]:
    """Validate a Google A2A /.well-known/agent.json Agent Card deterministically against A2M001-A2M010."""
    card, parse_findings = _coerce_json_input(agent_card, dict, "agent_card")
    if card is None:
        return finalize_report(parse_findings, {"normalized_card": None})

    findings: list[dict[str, Any]] = []
    pol = policy if isinstance(policy, dict) else {}

    # Global string-length (A2M005) & secret scan (A2M006) across entire card
    _walk_strings_for_secrets_and_limits(card, findings, root_path=root_path)

    # Required top-level fields (A2M001)
    name = card.get("name")
    if not isinstance(name, str) or not name.strip():
        findings.append(make_finding("A2M001", f"{root_path}.name", "Missing or empty Agent Card 'name'", f"{root_path}.name"))
    else:
        if len(name) > MAX_NAME_LEN:
            findings.append(make_finding("A2M005", f"{root_path}.name", f"Agent name exceeds {MAX_NAME_LEN} chars", f"len={len(name)}"))
        for msg in detect_unicode_smuggling(name):
            findings.append(make_finding("A2M007", f"{root_path}.name", msg, f"{root_path}.name"))
        pi = detect_prompt_injection(name)
        if pi:
            findings.append(make_finding("A2M007", f"{root_path}.name", f"Prompt-injection payload in name ({', '.join(pi)})", f"{root_path}.name"))

    desc = card.get("description")
    if not isinstance(desc, str) or not desc.strip():
        findings.append(make_finding("A2M001", f"{root_path}.description", "Missing or empty Agent Card 'description'", f"{root_path}.description"))
    else:
        for msg in detect_unicode_smuggling(desc):
            findings.append(make_finding("A2M007", f"{root_path}.description", msg, f"{root_path}.description"))
        pi = detect_prompt_injection(desc)
        if pi:
            findings.append(make_finding("A2M007", f"{root_path}.description", f"Prompt-injection payload in description ({', '.join(pi)})", f"{root_path}.description"))

    version = card.get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version.strip()):
        findings.append(
            make_finding(
                "A2M001",
                f"{root_path}.version",
                "Agent Card 'version' must be a valid SemVer string (e.g. '1.0.0')",
                f"version={version!r}",
            )
        )

    # Endpoint URL (A2M002 + A2M003)
    allowed_domains = pol.get("allowed_domains") if isinstance(pol.get("allowed_domains"), list) else None
    u_findings, norm_host = validate_endpoint_url(
        card.get("url"),
        field_label=f"{root_path}.url",
        allowed_domains=allowed_domains,
    )
    for uf in u_findings:
        findings.append(make_finding(uf.rule_id, f"{root_path}.url", uf.message, uf.evidence))

    # Optional provider/documentation URLs
    provider = card.get("provider")
    if provider is not None:
        if not isinstance(provider, dict):
            findings.append(make_finding("A2M001", f"{root_path}.provider", "provider must be an object", f"{root_path}.provider"))
        elif provider.get("url") is not None:
            pf, _ = validate_endpoint_url(provider.get("url"), field_label=f"{root_path}.provider.url")
            for uf in pf:
                findings.append(make_finding(uf.rule_id, f"{root_path}.provider.url", uf.message, uf.evidence))
    if card.get("documentationUrl") is not None:
        df, _ = validate_endpoint_url(card.get("documentationUrl"), field_label=f"{root_path}.documentationUrl")
        for uf in df:
            findings.append(make_finding(uf.rule_id, f"{root_path}.documentationUrl", uf.message, uf.evidence))

    # Authentication / securitySchemes (A2M002, A2M004, A2M006)
    auth_obj = card.get("authentication") if "authentication" in card else card.get("securitySchemes")
    auth_path = f"{root_path}.authentication" if "authentication" in card else f"{root_path}.securitySchemes"
    audit_auth_config(auth_obj, auth_path, findings)

    # Capabilities & Push Notifications (A2M001, A2M008)
    caps = card.get("capabilities")
    if not isinstance(caps, dict):
        findings.append(make_finding("A2M001", f"{root_path}.capabilities", "Missing or non-object 'capabilities'", f"{root_path}.capabilities"))
        caps = {}
    else:
        for cap_key in ("streaming", "pushNotifications", "stateTransitionHistory"):
            if cap_key in caps and not isinstance(caps[cap_key], bool):
                findings.append(
                    make_finding(
                        "A2M001",
                        f"{root_path}.capabilities.{cap_key}",
                        f"capabilities.{cap_key} must be a boolean",
                        f"{root_path}.capabilities.{cap_key}",
                    )
                )

    if caps.get("pushNotifications") is True or "pushNotificationConfig" in card or "webhook" in card:
        wh_cfg = card.get("pushNotificationConfig") if "pushNotificationConfig" in card else card.get("webhook")
        wh_path = f"{root_path}.pushNotificationConfig" if "pushNotificationConfig" in card else f"{root_path}.webhook"
        audit_webhook_config(wh_cfg, wh_path, findings)

    # Default MIME modes (A2M001, A2M010)
    in_modes = _audit_mime_modes(card.get("defaultInputModes"), f"{root_path}.defaultInputModes", findings, required=True)
    out_modes = _audit_mime_modes(card.get("defaultOutputModes"), f"{root_path}.defaultOutputModes", findings, required=True)

    # Skills array (A2M001, A2M005, A2M007, A2M010)
    skills = card.get("skills")
    normalized_skills: list[dict[str, Any]] = []
    if not isinstance(skills, list) or not skills:
        findings.append(make_finding("A2M001", f"{root_path}.skills", "Agent Card must define a non-empty 'skills' list", f"{root_path}.skills"))
    else:
        if len(skills) > MAX_SKILLS:
            findings.append(
                make_finding(
                    "A2M005",
                    f"{root_path}.skills",
                    f"skills array count ({len(skills)}) exceeds maximum limit ({MAX_SKILLS})",
                    f"len={len(skills)}",
                )
            )
        seen_ids: set[str] = set()
        seen_norm_ids: set[str] = set()
        for idx, sk in enumerate(skills[: MAX_SKILLS + 1]):
            spath = f"{root_path}.skills[{idx}]"
            if not isinstance(sk, dict):
                findings.append(make_finding("A2M001", spath, "Each skill entry must be an object", spath))
                continue
            sid = sk.get("id")
            sname = sk.get("name")
            sdesc = sk.get("description")
            if not isinstance(sid, str) or not sid.strip():
                findings.append(make_finding("A2M001", f"{spath}.id", "Skill missing non-empty 'id'", f"{spath}.id"))
            else:
                if not is_valid_strict_id(sid):
                    findings.append(
                        make_finding(
                            "A2M007",
                            f"{spath}.id",
                            f"Skill id '{sid}' violates strict ASCII identifier grammar ^[a-z][a-z0-9_-]{{0,63}}$",
                            f"id={sid[:64]}",
                        )
                    )
                if sid in seen_ids:
                    findings.append(make_finding("A2M001", f"{spath}.id", f"Duplicate skill id '{sid}'", f"id={sid}"))
                seen_ids.add(sid)
                nid = normalize_identifier(sid)
                if nid and nid in seen_norm_ids:
                    findings.append(
                        make_finding(
                            "A2M007",
                            f"{spath}.id",
                            f"Skill id '{sid}' collides with another skill after normalization ('{nid}')",
                            f"norm_id={nid}",
                        )
                    )
                if nid:
                    seen_norm_ids.add(nid)

            if not isinstance(sname, str) or not sname.strip():
                findings.append(make_finding("A2M001", f"{spath}.name", "Skill missing non-empty 'name'", f"{spath}.name"))
            else:
                for msg in detect_unicode_smuggling(sname):
                    findings.append(make_finding("A2M007", f"{spath}.name", msg, f"{spath}.name"))
                pi = detect_prompt_injection(sname)
                if pi:
                    findings.append(make_finding("A2M007", f"{spath}.name", f"Prompt-injection payload in skill name ({', '.join(pi)})", f"{spath}.name"))

            if not isinstance(sdesc, str) or not sdesc.strip():
                findings.append(make_finding("A2M001", f"{spath}.description", "Skill missing non-empty 'description'", f"{spath}.description"))
            else:
                for msg in detect_unicode_smuggling(sdesc):
                    findings.append(make_finding("A2M007", f"{spath}.description", msg, f"{spath}.description"))
                pi = detect_prompt_injection(sdesc)
                if pi:
                    findings.append(
                        make_finding(
                            "A2M007",
                            f"{spath}.description",
                            f"Prompt-injection payload in skill description ({', '.join(pi)})",
                            f"{spath}.description",
                        )
                    )

            tags = sk.get("tags")
            if tags is not None:
                if not isinstance(tags, list):
                    findings.append(make_finding("A2M001", f"{spath}.tags", "Skill tags must be a list", f"{spath}.tags"))
                else:
                    if len(tags) > MAX_TAGS_PER_SKILL:
                        findings.append(make_finding("A2M005", f"{spath}.tags", f"Skill tags count exceeds {MAX_TAGS_PER_SKILL}", f"len={len(tags)}"))
                    for tidx, tag in enumerate(tags[: MAX_TAGS_PER_SKILL + 1]):
                        if not isinstance(tag, str):
                            findings.append(make_finding("A2M001", f"{spath}.tags[{tidx}]", "Skill tag must be a string", f"{spath}.tags[{tidx}]"))
                        else:
                            for msg in detect_unicode_smuggling(tag):
                                findings.append(make_finding("A2M007", f"{spath}.tags[{tidx}]", msg, f"{spath}.tags[{tidx}]"))
                            pi = detect_prompt_injection(tag)
                            if pi:
                                findings.append(make_finding("A2M007", f"{spath}.tags[{tidx}]", f"Prompt-injection in skill tag ({', '.join(pi)})", f"{spath}.tags[{tidx}]"))

            examples = sk.get("examples")
            if examples is not None:
                if not isinstance(examples, list):
                    findings.append(make_finding("A2M001", f"{spath}.examples", "Skill examples must be a list", f"{spath}.examples"))
                else:
                    if len(examples) > MAX_EXAMPLES_PER_SKILL:
                        findings.append(make_finding("A2M005", f"{spath}.examples", f"Skill examples count exceeds {MAX_EXAMPLES_PER_SKILL}", f"len={len(examples)}"))
                    for eidx, ex in enumerate(examples[: MAX_EXAMPLES_PER_SKILL + 1]):
                        if not isinstance(ex, str):
                            findings.append(make_finding("A2M001", f"{spath}.examples[{eidx}]", "Skill example must be a string", f"{spath}.examples[{eidx}]"))
                        else:
                            for msg in detect_unicode_smuggling(ex):
                                findings.append(make_finding("A2M007", f"{spath}.examples[{eidx}]", msg, f"{spath}.examples[{eidx}]"))
                            pi = detect_prompt_injection(ex)
                            if pi:
                                findings.append(
                                    make_finding(
                                        "A2M007",
                                        f"{spath}.examples[{eidx}]",
                                        f"Prompt-injection payload in skill example ({', '.join(pi)})",
                                        f"{spath}.examples[{eidx}]",
                                    )
                                )

            s_in = _audit_mime_modes(sk.get("inputModes"), f"{spath}.inputModes", findings, required=False) or in_modes
            s_out = _audit_mime_modes(sk.get("outputModes"), f"{spath}.outputModes", findings, required=False) or out_modes

            if "inputSchema" in sk and sk["inputSchema"] is not None:
                audit_mcp_json_schema(sk["inputSchema"], f"{spath}.inputSchema", findings)

            if isinstance(sid, str) and isinstance(sname, str):
                normalized_skills.append({
                    "id": sid,
                    "name": sname,
                    "inputModes": s_in,
                    "outputModes": s_out,
                })

    # Optional explicit timeout/hop ceilings on card metadata
    if "limits" in card:
        _audit_bridge_limits(card.get("limits"), f"{root_path}.limits", findings, required=False)

    # Deterministic digest of redacted card summary
    summary_payload = {
        "name": name if isinstance(name, str) else "",
        "version": version if isinstance(version, str) else "",
        "host": norm_host or "",
        "skill_ids": [s["id"] for s in normalized_skills],
        "defaultInputModes": in_modes,
        "defaultOutputModes": out_modes,
    }
    digest = hashlib.sha256(json.dumps(summary_payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    summary_payload["card_digest"] = digest
    summary_payload["skill_count"] = len(normalized_skills)

    return finalize_report(findings, {"normalized_card": summary_payload})


def _audit_bridge_limits(
    cfg: Any,
    path: str,
    findings: list[dict[str, Any]],
    *,
    required: bool = True,
) -> None:
    if not isinstance(cfg, dict):
        if required:
            findings.append(make_finding("A2M009", path, "Bridge config missing task timeout and hop/fanout budget limits", path))
        return

    timeout_ms = cfg.get("timeout_ms")
    if timeout_ms is None and "timeoutSeconds" in cfg:
        ts = cfg.get("timeoutSeconds")
        timeout_ms = ts * 1000 if is_strict_int(ts) else ts

    if required or timeout_ms is not None:
        if not is_strict_int(timeout_ms) or timeout_ms <= 0 or timeout_ms > MAX_TIMEOUT_MS:
            findings.append(
                make_finding(
                    "A2M009",
                    f"{path}.timeout_ms",
                    f"timeout_ms must be a strict integer in 1..{MAX_TIMEOUT_MS}",
                    f"timeout_ms={timeout_ms!r}",
                )
            )

    max_hops = cfg.get("max_hops")
    if required or max_hops is not None:
        if not is_strict_int(max_hops) or max_hops <= 0 or max_hops > MAX_HOPS:
            findings.append(
                make_finding(
                    "A2M009",
                    f"{path}.max_hops",
                    f"max_hops must be a strict integer in 1..{MAX_HOPS}",
                    f"max_hops={max_hops!r}",
                )
            )

    max_fanout = cfg.get("max_fanout")
    if required or max_fanout is not None:
        if not is_strict_int(max_fanout) or max_fanout <= 0 or max_fanout > MAX_FANOUT:
            findings.append(
                make_finding(
                    "A2M009",
                    f"{path}.max_fanout",
                    f"max_fanout must be a strict integer in 1..{MAX_FANOUT}",
                    f"max_fanout={max_fanout!r}",
                )
            )

    max_total = cfg.get("max_total_tasks")
    if max_total is not None:
        if not is_strict_int(max_total) or max_total <= 0 or max_total > MAX_TOTAL_TASKS:
            findings.append(
                make_finding(
                    "A2M009",
                    f"{path}.max_total_tasks",
                    f"max_total_tasks must be a strict integer in 1..{MAX_TOTAL_TASKS}",
                    f"max_total_tasks={max_total!r}",
                )
            )


def audit_bridge_security(
    *,
    agent_cards: Any = None,
    mcp_tools: Any = None,
    bridge_config: Any = None,
    explain_rule_id: str | None = None,
) -> dict[str, Any]:
    """Run unified A2M001-A2M010 security audit across A2A Agent Cards, MCP tools, and bridge config."""
    if explain_rule_id:
        return explain_rule(explain_rule_id)

    findings: list[dict[str, Any]] = []
    cards_checked = 0
    tools_checked = 0

    # Parse optional bridge_config
    bcfg: dict[str, Any] = {}
    if bridge_config is not None:
        parsed_cfg, cfg_err = _coerce_json_input(bridge_config, dict, "bridge_config")
        if parsed_cfg is None:
            findings.extend(cfg_err)
        else:
            bcfg = parsed_cfg
            _walk_strings_for_secrets_and_limits(bcfg, findings, root_path="$.bridge_config")

    # Audit TLS settings inside bridge_config (A2M002)
    tls_cfg = bcfg.get("tls")
    if isinstance(tls_cfg, dict):
        if tls_cfg.get("verify_tls") is False:
            findings.append(make_finding("A2M002", "$.bridge_config.tls.verify_tls", "TLS certificate verification cannot be disabled (verify_tls=false)", "verify_tls=false"))
        min_tls = str(tls_cfg.get("min_tls_version") or "1.2").strip().lower()
        if min_tls in WEAK_TLS_VERSIONS:
            findings.append(make_finding("A2M002", "$.bridge_config.tls.min_tls_version", f"Weak TLS version '{min_tls}' disallowed (minimum TLS 1.2)", f"min_tls_version={min_tls}"))
        ciphers = tls_cfg.get("ciphers")
        if isinstance(ciphers, list):
            for c in ciphers:
                cu = str(c).upper()
                if any(tok in cu for tok in WEAK_CIPHER_TOKENS):
                    findings.append(make_finding("A2M002", "$.bridge_config.tls.ciphers", f"Weak cipher suite '{c}' disallowed", f"cipher={c}"))

    # Audit timeout/hop/fanout budgets (A2M009)
    _audit_bridge_limits(bcfg if bcfg else None, "$.bridge_config", findings, required=True)

    # Audit webhook config if present in bridge_config (A2M008)
    if "webhook" in bcfg or "pushNotificationConfig" in bcfg:
        wh = bcfg.get("pushNotificationConfig") if "pushNotificationConfig" in bcfg else bcfg.get("webhook")
        audit_webhook_config(wh, "$.bridge_config.webhook", findings)

    # Audit explicit allowlist & read-only boundary (A2M010)
    allowlist = bcfg.get("allowlist")
    if not isinstance(allowlist, list) or not [x for x in allowlist if isinstance(x, str) and x.strip()]:
        findings.append(
            make_finding(
                "A2M010",
                "$.bridge_config.allowlist",
                "Bridge configuration missing explicit non-empty skill/tool allowlist",
                "$.bridge_config.allowlist",
            )
        )
    elif any("*" in str(x) for x in allowlist):
        findings.append(
            make_finding(
                "A2M010",
                "$.bridge_config.allowlist",
                "Wildcard '*' entry in bridge allowlist is disallowed",
                "$.bridge_config.allowlist",
            )
        )

    read_only_only = bcfg.get("read_only_only", True)
    if not isinstance(read_only_only, bool):
        findings.append(make_finding("A2M001", "$.bridge_config.read_only_only", "read_only_only must be a boolean", "$.bridge_config.read_only_only"))
        read_only_only = True

    # Audit Agent Cards
    if agent_cards is not None:
        parsed_cards, c_err = _coerce_json_input(agent_cards, list, "agent_cards")
        if parsed_cards is None:
            findings.extend(c_err)
        else:
            if len(parsed_cards) > MAX_SKILLS:
                findings.append(make_finding("A2M005", "$.agent_cards", f"agent_cards count ({len(parsed_cards)}) exceeds {MAX_SKILLS}", f"len={len(parsed_cards)}"))
            for idx, card in enumerate(parsed_cards[: MAX_SKILLS + 1]):
                cards_checked += 1
                res = validate_agent_card(card, policy=bcfg, root_path=f"$.agent_cards[{idx}]")
                findings.extend(res["findings"])

    # Audit MCP tools
    if mcp_tools is not None:
        parsed_tools, t_err = _coerce_json_input(mcp_tools, list, "mcp_tools")
        if parsed_tools is None:
            findings.extend(t_err)
        else:
            if len(parsed_tools) > MAX_MCP_TOOLS:
                findings.append(make_finding("A2M005", "$.mcp_tools", f"mcp_tools count ({len(parsed_tools)}) exceeds {MAX_MCP_TOOLS}", f"len={len(parsed_tools)}"))
            seen_norm: set[str] = set()
            for idx, tool in enumerate(parsed_tools[: MAX_MCP_TOOLS + 1]):
                tpath = f"$.mcp_tools[{idx}]"
                tools_checked += 1
                if not isinstance(tool, dict):
                    findings.append(make_finding("A2M001", tpath, "MCP tool definition must be an object", tpath))
                    continue
                _walk_strings_for_secrets_and_limits(tool, findings, root_path=tpath)
                tname = tool.get("name")
                tdesc = tool.get("description")
                if not isinstance(tname, str) or not is_valid_strict_id(tname):
                    findings.append(
                        make_finding(
                            "A2M007",
                            f"{tpath}.name",
                            f"MCP tool name '{tname}' violates strict ASCII identifier grammar ^[a-z][a-z0-9_-]{{0,63}}$",
                            f"name={str(tname)[:64]}",
                        )
                    )
                else:
                    nid = normalize_identifier(tname)
                    if nid in seen_norm:
                        findings.append(make_finding("A2M007", f"{tpath}.name", f"Duplicate/colliding MCP tool name '{tname}'", f"name={tname}"))
                    seen_norm.add(nid)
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
                    findings.append(make_finding("A2M001", f"{tpath}.description", "MCP tool missing non-empty description", f"{tpath}.description"))
                else:
                    for msg in detect_unicode_smuggling(tdesc):
                        findings.append(make_finding("A2M007", f"{tpath}.description", msg, f"{tpath}.description"))
                    pi = detect_prompt_injection(tdesc)
                    if pi:
                        findings.append(make_finding("A2M007", f"{tpath}.description", f"Prompt-injection payload in MCP tool description ({', '.join(pi)})", f"{tpath}.description"))
                audit_mcp_json_schema(tool.get("inputSchema"), f"{tpath}.inputSchema", findings)

                ann = tool.get("annotations")
                if read_only_only and isinstance(ann, dict):
                    if ann.get("destructiveHint") is True or ann.get("readOnlyHint") is False:
                        findings.append(
                            make_finding(
                                "A2M010",
                                f"{tpath}.annotations",
                                f"MCP tool '{tname}' declares destructive/non-read-only annotations under read_only_only=true",
                                f"{tpath}.annotations",
                            )
                        )

    return finalize_report(
        findings,
        {
            "audited": {
                "agent_cards": cards_checked,
                "mcp_tools": tools_checked,
                "bridge_config_present": bool(bcfg),
            }
        },
    )

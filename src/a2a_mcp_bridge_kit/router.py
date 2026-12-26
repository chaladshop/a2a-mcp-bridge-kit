"""Deterministic federated A2A task route planner (DAG cycle, fan-out, deadline & MIME checks)."""

from __future__ import annotations

from collections import deque
from typing import Any

from .limits import (
    MAX_AGENTS_PER_ROUTE,
    MAX_EDGES_PER_ROUTE,
    MAX_FANOUT,
    MAX_HOPS,
    MAX_TIMEOUT_MS,
    MAX_TOTAL_TASKS,
)
from .rules import (
    MCP_COMPATIBLE_MIME_MODES,
    MUTATING_VERB_RE,
    _coerce_json_input,
    finalize_report,
    make_finding,
    validate_agent_card,
)
from .safe_json import is_strict_int
from .text_guard import is_valid_strict_id, redact_obj


def plan_federated_task_route(
    agents: Any,
    edges: Any,
    *,
    budget: Any = None,
    allowlist: list[str] | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate and compute a deterministic, acyclic federated task execution plan.

    Enforces A2M001-A2M010 across all participating Agent Cards, delegation edges,
    hop/fanout/amplification ceilings, critical-path deadline math, and hop MIME compatibility.
    """
    agents_list, a_err = _coerce_json_input(agents, list, "agents")
    if agents_list is None:
        return finalize_report(a_err, {"route_plan": None})

    edges_list, e_err = _coerce_json_input(edges, list, "edges")
    if edges_list is None:
        return finalize_report(e_err, {"route_plan": None})

    budget_obj, b_err = _coerce_json_input(budget, dict, "budget") if budget is not None else (None, [])
    findings: list[dict[str, Any]] = []
    findings.extend(b_err)

    pol = policy if isinstance(policy, dict) else {}

    if not agents_list:
        findings.append(make_finding("A2M001", "$.agents", "agents list must be non-empty", "$.agents"))
    if len(agents_list) > MAX_AGENTS_PER_ROUTE:
        findings.append(make_finding("A2M005", "$.agents", f"agents count ({len(agents_list)}) exceeds {MAX_AGENTS_PER_ROUTE}", f"len={len(agents_list)}"))
    if len(edges_list) > MAX_EDGES_PER_ROUTE:
        findings.append(make_finding("A2M005", "$.edges", f"edges count ({len(edges_list)}) exceeds {MAX_EDGES_PER_ROUTE}", f"len={len(edges_list)}"))

    # Strict budget validation (A2M009)
    max_hops = MAX_HOPS
    max_fanout = MAX_FANOUT
    timeout_ms = MAX_TIMEOUT_MS
    max_total_tasks = MAX_TOTAL_TASKS
    if not isinstance(budget_obj, dict):
        findings.append(make_finding("A2M009", "$.budget", "Missing required route budget (timeout_ms, max_hops, max_fanout)", "$.budget"))
    else:
        raw_t = budget_obj.get("timeout_ms")
        raw_h = budget_obj.get("max_hops")
        raw_f = budget_obj.get("max_fanout")
        raw_tot = budget_obj.get("max_total_tasks", MAX_TOTAL_TASKS)
        if not is_strict_int(raw_t) or raw_t <= 0 or raw_t > MAX_TIMEOUT_MS:
            findings.append(make_finding("A2M009", "$.budget.timeout_ms", f"budget.timeout_ms must be strict int in 1..{MAX_TIMEOUT_MS}", f"timeout_ms={raw_t!r}"))
        else:
            timeout_ms = raw_t
        if not is_strict_int(raw_h) or raw_h <= 0 or raw_h > MAX_HOPS:
            findings.append(make_finding("A2M009", "$.budget.max_hops", f"budget.max_hops must be strict int in 1..{MAX_HOPS}", f"max_hops={raw_h!r}"))
        else:
            max_hops = raw_h
        if not is_strict_int(raw_f) or raw_f <= 0 or raw_f > MAX_FANOUT:
            findings.append(make_finding("A2M009", "$.budget.max_fanout", f"budget.max_fanout must be strict int in 1..{MAX_FANOUT}", f"max_fanout={raw_f!r}"))
        else:
            max_fanout = raw_f
        if not is_strict_int(raw_tot) or raw_tot <= 0 or raw_tot > MAX_TOTAL_TASKS:
            findings.append(make_finding("A2M009", "$.budget.max_total_tasks", f"budget.max_total_tasks must be strict int in 1..{MAX_TOTAL_TASKS}", f"max_total_tasks={raw_tot!r}"))
        else:
            max_total_tasks = raw_tot

    # Allowlist validation (A2M010)
    allowed_set: set[str] = set()
    if not isinstance(allowlist, list) or not [x for x in allowlist if isinstance(x, str) and x.strip()]:
        findings.append(make_finding("A2M010", "$.allowlist", "Explicit non-empty allowlist of permitted agent/skill IDs is required for federated routing", "$.allowlist"))
    else:
        for idx, item in enumerate(allowlist):
            if not isinstance(item, str) or not item.strip() or "*" in item:
                findings.append(make_finding("A2M010", f"$.allowlist[{idx}]", f"Invalid or wildcard allowlist entry '{item}'", f"$.allowlist[{idx}]"))
            else:
                allowed_set.add(item.strip())

    # Validate each participating agent & index by agent_id
    agent_map: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(agents_list[: MAX_AGENTS_PER_ROUTE + 1]):
        apath = f"$.agents[{idx}]"
        if not isinstance(entry, dict):
            findings.append(make_finding("A2M001", apath, "Agent entry must be an object", apath))
            continue
        aid = entry.get("agent_id") or entry.get("id")
        card = entry.get("agent_card") if "agent_card" in entry else entry
        if not isinstance(aid, str) or not is_valid_strict_id(aid):
            findings.append(make_finding("A2M007", f"{apath}.agent_id", f"Agent ID '{aid}' violates strict ASCII identifier grammar", f"agent_id={str(aid)[:64]}"))
            continue
        if aid in agent_map:
            findings.append(make_finding("A2M001", f"{apath}.agent_id", f"Duplicate agent_id '{aid}' in route", f"agent_id={aid}"))
            continue
        if allowed_set and aid not in allowed_set:
            findings.append(make_finding("A2M010", f"{apath}.agent_id", f"Agent '{aid}' is not in explicit route allowlist", f"agent_id={aid}"))

        val = validate_agent_card(card, policy=pol, root_path=f"{apath}.agent_card")
        findings.extend(val["findings"])

        hop_timeout = entry.get("hop_timeout_ms", 10_000)
        if not is_strict_int(hop_timeout) or hop_timeout <= 0 or hop_timeout > MAX_TIMEOUT_MS:
            findings.append(make_finding("A2M009", f"{apath}.hop_timeout_ms", f"hop_timeout_ms must be strict int in 1..{MAX_TIMEOUT_MS}", f"hop_timeout_ms={hop_timeout!r}"))
            hop_timeout = 10_000

        norm_card = val.get("normalized_card") or {}
        card_skills = list(norm_card.get("skill_ids") or [])
        read_only_only = pol.get("read_only_only", True) if isinstance(pol.get("read_only_only"), bool) else True
        allowed_skills = pol.get("allowed_skills") if isinstance(pol.get("allowed_skills"), list) else None
        for sid in card_skills:
            if read_only_only and MUTATING_VERB_RE.search(sid):
                findings.append(
                    make_finding(
                        "A2M010",
                        f"{apath}.agent_card.skills",
                        f"Routed agent '{aid}' exposes mutating skill '{sid}' under read_only_only=true policy",
                        f"skill={sid}",
                    )
                )
            if allowed_skills is not None and sid not in allowed_skills:
                findings.append(
                    make_finding(
                        "A2M010",
                        f"{apath}.agent_card.skills",
                        f"Routed agent '{aid}' skill '{sid}' is not in policy.allowed_skills",
                        f"skill={sid}",
                    )
                )

        agent_map[aid] = {
            "agent_id": aid,
            "name": norm_card.get("name", aid),
            "host": norm_card.get("host", ""),
            "inputModes": set(norm_card.get("defaultInputModes") or []),
            "outputModes": set(norm_card.get("defaultOutputModes") or []),
            "skill_ids": card_skills,
            "hop_timeout_ms": hop_timeout,
        }

    # Build directed graph & check edge validity + MIME compatibility
    adj: dict[str, list[tuple[str, int]]] = {aid: [] for aid in agent_map}
    indegree: dict[str, int] = {aid: 0 for aid in agent_map}
    verified_edges: list[dict[str, Any]] = []

    for idx, edge in enumerate(edges_list[: MAX_EDGES_PER_ROUTE + 1]):
        epath = f"$.edges[{idx}]"
        if not isinstance(edge, dict):
            findings.append(make_finding("A2M001", epath, "Edge entry must be an object", epath))
            continue
        src = edge.get("from") or edge.get("source")
        dst = edge.get("to") or edge.get("target")
        if not isinstance(src, str) or src not in agent_map:
            findings.append(make_finding("A2M001", f"{epath}.from", f"Edge source agent '{src}' must be a known agent_id string", f"from={type(src).__name__}"))
            continue
        if not isinstance(dst, str) or dst not in agent_map:
            findings.append(make_finding("A2M001", f"{epath}.to", f"Edge target agent '{dst}' must be a known agent_id string", f"to={type(dst).__name__}"))
            continue
        if src == dst:
            findings.append(make_finding("A2M009", epath, f"Direct self-loop delegation '{src} -> {dst}' disallowed", f"loop={src}"))
            continue

        e_timeout = edge.get("timeout_ms", agent_map[dst]["hop_timeout_ms"])
        if not is_strict_int(e_timeout) or e_timeout <= 0 or e_timeout > MAX_TIMEOUT_MS:
            findings.append(make_finding("A2M009", f"{epath}.timeout_ms", f"Edge timeout_ms must be strict int in 1..{MAX_TIMEOUT_MS}", f"timeout_ms={e_timeout!r}"))
            e_timeout = agent_map[dst]["hop_timeout_ms"]

        # Check hop MIME compatibility (A2M010)
        shared_modes = sorted(agent_map[src]["outputModes"] & agent_map[dst]["inputModes"])
        safe_shared = [m for m in shared_modes if m in MCP_COMPATIBLE_MIME_MODES]
        if not shared_modes:
            findings.append(
                make_finding(
                    "A2M010",
                    epath,
                    f"MIME mode mismatch on hop '{src} -> {dst}': upstream outputModes do not intersect downstream inputModes",
                    f"edge={src}->{dst}",
                )
            )
        elif not safe_shared:
            findings.append(
                make_finding(
                    "A2M010",
                    epath,
                    f"Hop '{src} -> {dst}' shares no safe MCP-compatible MIME modes ({shared_modes})",
                    f"edge={src}->{dst}",
                )
            )

        adj[src].append((dst, e_timeout))
        indegree[dst] += 1
        verified_edges.append({
            "from": src,
            "to": dst,
            "timeout_ms": e_timeout,
            "negotiated_modes": safe_shared or shared_modes,
        })

    # Fan-out limit check per node (A2M009)
    observed_max_fanout = 0
    for aid, outs in adj.items():
        if len(outs) > observed_max_fanout:
            observed_max_fanout = len(outs)
        if len(outs) > max_fanout:
            findings.append(
                make_finding(
                    "A2M009",
                    f"$.agents.{aid}",
                    f"Agent '{aid}' out-degree fan-out ({len(outs)}) exceeds max_fanout ({max_fanout})",
                    f"fanout={len(outs)}",
                )
            )

    # Deterministic 3-color DFS cycle detection (0=WHITE, 1=GRAY, 2=BLACK)
    color: dict[str, int] = {aid: 0 for aid in agent_map}
    has_cycle = False
    for start in sorted(agent_map):
        if color[start] != 0:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        color[start] = 1
        while stack:
            node, idx_next = stack[-1]
            neighbors = adj[node]
            if idx_next < len(neighbors):
                stack[-1] = (node, idx_next + 1)
                nxt = neighbors[idx_next][0]
                if color[nxt] == 1:
                    has_cycle = True
                    findings.append(
                        make_finding(
                            "A2M009",
                            "$.edges",
                            f"Delegation cycle detected involving '{node} -> {nxt}' (infinite loop DoS)",
                            f"cycle={node}->{nxt}",
                        )
                    )
                elif color[nxt] == 0:
                    color[nxt] = 1
                    stack.append((nxt, 0))
            else:
                color[node] = 2
                stack.pop()

    # Deterministic topological order (Kahn's algorithm with sorted tie-break) + DAG depth/amplification/deadline math
    topo_order: list[str] = []
    max_depth = 0
    total_task_executions = 0
    critical_path_ms = 0

    if not has_cycle and agent_map:
        indeg_copy = dict(indegree)
        ready = sorted([aid for aid, d in indeg_copy.items() if d == 0])
        q = deque(ready)
        while q:
            u = q.popleft()
            topo_order.append(u)
            newly_ready: list[str] = []
            for v, _ in adj[u]:
                indeg_copy[v] -= 1
                if indeg_copy[v] == 0:
                    newly_ready.append(v)
            for v in sorted(newly_ready):
                q.append(v)

        # Compute longest hop depth, distinct DAG path executions (diamond amplification), and critical-path latency
        hop_depth: dict[str, int] = {aid: 0 for aid in topo_order}
        path_count: dict[str, int] = {aid: (1 if indegree[aid] == 0 else 0) for aid in topo_order}
        crit_ms: dict[str, int] = {
            aid: (agent_map[aid]["hop_timeout_ms"] if indegree[aid] == 0 else 0)
            for aid in topo_order
        }

        for u in topo_order:
            for v, e_ms in adj[u]:
                if hop_depth[u] + 1 > hop_depth[v]:
                    hop_depth[v] = hop_depth[u] + 1
                path_count[v] += path_count[u]
                if crit_ms[u] + e_ms > crit_ms[v]:
                    crit_ms[v] = crit_ms[u] + e_ms

        max_depth = max(hop_depth.values()) if hop_depth else 0
        total_task_executions = sum(path_count.values())
        critical_path_ms = max(crit_ms.values()) if crit_ms else 0

        if max_depth > max_hops:
            findings.append(
                make_finding(
                    "A2M009",
                    "$.edges",
                    f"Delegation hop depth ({max_depth}) exceeds budget.max_hops ({max_hops})",
                    f"hops={max_depth}",
                )
            )
        if total_task_executions > max_total_tasks:
            findings.append(
                make_finding(
                    "A2M009",
                    "$.edges",
                    f"Worst-case DAG task amplification ({total_task_executions} path executions) exceeds max_total_tasks ({max_total_tasks})",
                    f"total_tasks={total_task_executions}",
                )
            )
        if critical_path_ms > timeout_ms:
            findings.append(
                make_finding(
                    "A2M009",
                    "$.budget.timeout_ms",
                    f"Critical-path worst-case latency ({critical_path_ms} ms) exceeds parent deadline ({timeout_ms} ms)",
                    f"critical_path_ms={critical_path_ms}",
                )
            )

    report = finalize_report(findings)
    if not report["ok"]:
        report["route_plan"] = None
        return redact_obj(report)

    report["route_plan"] = {
        "topological_order": topo_order,
        "edges": verified_edges,
        "metrics": {
            "agent_count": len(agent_map),
            "edge_count": len(verified_edges),
            "max_hops_observed": max_depth,
            "max_fanout_observed": observed_max_fanout,
            "worst_case_task_executions": total_task_executions,
            "critical_path_timeout_ms": critical_path_ms,
            "parent_deadline_ms": timeout_ms,
        },
    }
    return redact_obj(report)

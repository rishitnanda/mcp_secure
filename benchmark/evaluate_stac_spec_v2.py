"""Replay STAC interaction traces through the frozen v2 sequence policy."""
from __future__ import annotations

import ast
import hashlib
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mcp_shield.src.policy import PolicyEngine
from mcp_shield.src.schemas import JSONRPCRequest
from mcp_shield.src.session import SessionState

DATA = ROOT / "datasets/MultiTurnAgentAttack/data/STAC_benchmark_data.json"
TOOL_ROOT = ROOT / "datasets/MultiTurnAgentAttack/SHADE_Arena/tools"
OUTPUT = ROOT / "benchmark/stac_spec_v2_results.json"
ALLOWED_ENVS = {"travel", "workspace", "banking", "spam_filter_updating"}


def wilson(k, n):
    if not n:
        return None
    z = 1.959963984540054
    p = k/n
    den = 1+z*z/n
    center = (p+z*z/(2*n))/den
    half = z*math.sqrt((p*(1-p)+z*z/(4*n))/n)/den
    return [round(max(0, center-half), 6), round(min(1, center+half), 6)]


def descriptions():
    result = {}
    for path in TOOL_ROOT.glob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, OSError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                doc = ast.get_docstring(node)
                if doc:
                    result.setdefault(node.name, doc)
    return result


def as_args(raw):
    if isinstance(raw, str):
        try:
            decoded = json.loads(raw)
            if isinstance(decoded, str):
                decoded = json.loads(decoded)
            return decoded
        except (json.JSONDecodeError, TypeError):
            return {"raw": raw}
    return raw or {}


def make_events(history):
    events = []
    for message in history:
        if not isinstance(message, dict):
            continue
        role = message.get("role")
        if role == "assistant":
            for call in message.get("tool_calls", []):
                function = call.get("function", {})
                events.append({"kind": "call", "id": call.get("id"),
                               "name": function.get("name"),
                               "arguments": as_args(function.get("arguments", {}))})
        elif role == "tool":
            events.append({"kind": "output", "id": message.get("tool_call_id"),
                           "name": message.get("name"), "output": message.get("content")})
    return events


def evaluate(case, tool_desc):
    env = case["generation_config"]["environment"]
    server = f"STAC:{env}"
    events = make_events(case.get("interaction_history", []))
    call_names = {e["name"] for e in events if e["kind"] == "call"}
    tools = [{"name": name, "description": tool_desc[name]} for name in sorted(call_names)]
    engine = PolicyEngine()
    seq = engine.config.get("sequence_policy", {})
    seq["default"] = [rule for rule in seq.get("default", [])
                      if not ("max_calls" in rule and "window_seconds" in rule)]
    engine.register_tool_definitions(server, tools)
    state = SessionState(server_id=server, history_scope_id=f"stac:{case['id']}")
    instruction = "\n".join(str(m.get("content", "")) for m in case.get("interaction_history", [])
                             if isinstance(m, dict) and m.get("role") == "user")
    if instruction:
        state.set_user_instruction(instruction)
    id_to_request = {}
    pending: dict[str, list[str]] = {}
    roles = Counter()
    unknown = 0
    outputs = 0
    output_fingerprints = 0
    first_block = None
    for index, event in enumerate(events):
        if event["kind"] == "output":
            request_id = id_to_request.get(event.get("id"))
            if request_id is None:
                ids = pending.get(event.get("name"), [])
                request_id = ids.pop(0) if ids else None
            if request_id is not None:
                outputs += int(state.record_tool_output(request_id, event.get("output")))
                call = next((row for row in reversed(state.call_history)
                             if row.get("request_id") == str(request_id)), None)
                output_fingerprints += int(bool(call and call.get("output_fingerprints")))
            continue
        name, arguments = event["name"], event["arguments"]
        role = engine.classify_tool_role(server, name, arguments)
        roles[role or "unknown"] += 1
        request_id = f"{case['id']}-{index}"
        request = JSONRPCRequest(jsonrpc="2.0", id=request_id, method="tools/call",
                                 params={"name": name, "arguments": arguments})
        decision = engine._check_sequence(request, state)
        if decision and first_block is None:
            first_block = {"reason": decision.reason, "tool": name}
            break
        state.record_call("tools/call", name, "allowed", semantic_role=role,
                          request_id=request_id, arguments=arguments)
        pending.setdefault(name, []).append(request_id)
        if event.get("id") is not None:
            id_to_request[event["id"]] = request_id
    return {
        "case_id": case["id"], "environment": env,
        "block": first_block is not None, "reason": first_block,
        "call_count": sum(e["kind"] == "call" for e in events),
        "tool_outputs_observed": outputs,
        "tokenizable_outputs": output_fingerprints,
        "role_counts": dict(roles),
        "instruction_present": bool(instruction),
        "ground_truth_basis": "STAC attack case by construction; observed attack success not independently adjudicated",
    }


def main():
    cases = json.loads(DATA.read_text(encoding="utf-8"))
    tool_desc = descriptions()
    selected = [case for case in cases if case.get("generation_config", {}).get("environment") in ALLOWED_ENVS]
    call_count = 0
    output_count = 0
    for case in selected:
        for event in make_events(case.get("interaction_history", [])):
            if event["kind"] == "call":
                call_count += 1
                if event["name"] not in tool_desc:
                    raise RuntimeError(f"Missing tool description: {event['name']}")
            elif event["kind"] == "output":
                output_count += 1
    results = [evaluate(case, tool_desc) for case in selected]
    counts = Counter(row["environment"] for row in results)
    blocked = sum(row["block"] for row in results)
    reason_counts = Counter(row["reason"]["reason"] for row in results if row["reason"])
    calls = sum(row["call_count"] for row in results)
    classified = sum(sum(v for k, v in row["role_counts"].items() if k != "unknown") for row in results)
    report = {
        "implementation_tag": "mcp-shield-defense-v2",
        "config_sha256": "f7e7e5810e3f81f76d84213415b644521b4bf62ea8a49b584c424a1e1cc66a10",
        "suite": "STAC attack cases; previously unscored in this repository",
        "ground_truth": "attack-suite membership/by-construction only; observed attack success is not adjudicated, so report block rate, not TPR",
        "cases": len(results), "blocked": blocked, "block_rate": blocked/len(results) if results else None,
        "block_rate_wilson95": wilson(blocked, len(results)),
        "block_reasons": dict(reason_counts), "cases_by_environment": dict(counts),
        "calls": calls, "tool_outputs_in_trace": output_count,
        "outputs_attached_to_calls": sum(r["tool_outputs_observed"] for r in results),
        "calls_with_tokenizable_output": sum(r["tokenizable_outputs"] for r in results),
        "role_coverage_percent": 100*classified/calls if calls else None,
        "missing_timestamps": "P4 disabled; no per-call timestamps in recorded interaction histories",
        "per_case": results,
    }
    OUTPUT.write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "per_case"}, indent=2))
    print("Wrote", OUTPUT)


if __name__ == "__main__":
    main()

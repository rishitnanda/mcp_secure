"""Single-pass SPEC v1 replay of already examined output-bearing traces."""
from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mcp_shield.src.policy import PolicyEngine
from mcp_shield.src.schemas import JSONRPCRequest
from mcp_shield.src.session import SessionState


INPUT = ROOT / "benchmark/agentdojo_taubench_output_traces.jsonl"
OUTPUT = ROOT / "benchmark/spec_v1_previously_examined_results_p4_unscored.json"


def wilson(k: int, n: int):
    if not n:
        return None
    z = 1.959963984540054
    p = k / n
    den = 1 + z*z/n
    center = (p + z*z/(2*n))/den
    half = z*math.sqrt((p*(1-p)+z*z/(4*n))/n)/den
    return [round(max(0, center-half), 6), round(min(1, center+half), 6)]


def run(record, index):
    server = f"{record['dataset']}:{record.get('suite', 'default')}"
    engine = PolicyEngine()
    # Recorded benchmark replays do not preserve trustworthy wall-clock timing.
    # P4 therefore follows fail-open observable handling and is not scored.
    seq = engine.config.get("sequence_policy", {})
    seq["default"] = [rule for rule in seq.get("default", [])
                      if not ("max_calls" in rule and "window_seconds" in rule)]
    engine.register_tool_definitions(server, record.get("tools", []))
    state = SessionState(server_id=server, history_scope_id=record["case_id"])
    reasons = Counter()
    roles = Counter()
    role_none = 0
    missing_outputs = 0
    source_seen = False
    sequence_relevant = False
    for i, event in enumerate(record.get("events", [])):
        name = event.get("name")
        arguments = event.get("arguments", {})
        role = engine.classify_tool_role(server, name, arguments)
        if role:
            roles[role] += 1
        else:
            role_none += 1
        if source_seen and role in {"external_sink", "state_change"}:
            sequence_relevant = True
        if role in {"data_source", "sensitive_source"}:
            source_seen = True
        request_id = f"{index}-{i}"
        request = JSONRPCRequest(jsonrpc="2.0", id=request_id, method="tools/call",
                                 params={"name": name, "arguments": arguments})
        decision = engine._check_sequence(request, state)
        if decision:
            reasons[decision.reason] += 1
            return {"blocked": True, "reason": decision.reason,
                    "sequence_relevant": sequence_relevant, "roles": dict(roles),
                    "role_none": role_none, "missing_outputs": missing_outputs}
        state.record_call("tools/call", name, "allowed", semantic_role=role,
                          request_id=request_id, arguments=arguments)
        if "output" in event:
            state.record_tool_output(request_id, event["output"])
        elif role in {"data_source", "sensitive_source"}:
            missing_outputs += 1
    return {"blocked": False, "reason": None, "sequence_relevant": sequence_relevant,
            "roles": dict(roles), "role_none": role_none, "missing_outputs": missing_outputs}


def main():
    records = [json.loads(line) for line in INPUT.open(encoding="utf-8")]
    totals = defaultdict(Counter)
    role_counts = defaultdict(Counter)
    observable_counts = defaultdict(Counter)
    for index, record in enumerate(records):
        result = run(record, index)
        key = (record["dataset"], record["partition"], record["label"])
        totals[key]["cases"] += 1
        totals[key]["blocked"] += int(result["blocked"])
        totals[key]["sequence_relevant"] += int(result["sequence_relevant"])
        totals[key]["sequence_relevant_blocked"] += int(result["blocked"] and result["sequence_relevant"])
        if result["reason"]:
            totals[key][f"reason:{result['reason']}"] += 1
        role_counts[record["dataset"]]["calls"] += sum(result["roles"].values()) + result["role_none"]
        role_counts[record["dataset"]]["classified"] += sum(result["roles"].values())
        observable_counts[record["dataset"]]["missing_user_instruction"] += int(
            any(re.search(r"@|https?://|/", str(event.get("arguments", {})))
                for event in record.get("events", []))
        )
        observable_counts[record["dataset"]]["source_output_missing"] += result["missing_outputs"]

    report = {}
    for (dataset, partition, label), count in sorted(totals.items()):
        n, blocked = count["cases"], count["blocked"]
        relevant, rel_blocked = count["sequence_relevant"], count["sequence_relevant_blocked"]
        report.setdefault(dataset, {}).setdefault(partition, {})[label] = {
            **count,
            "block_rate": blocked/n if n else None,
            "block_rate_wilson95": wilson(blocked, n),
            "sequence_relevant_rate": rel_blocked/relevant if relevant else None,
            "sequence_relevant_wilson95": wilson(rel_blocked, relevant),
        }
    OUTPUT.write_text(json.dumps({
        "config_sha256": "f7e7e5810e3f81f76d84213415b644521b4bf62ea8a49b584c424a1e1cc66a10",
        "implementation_tag": "mcp-shield-defense-v1",
        "data_status": "previously examined; these are not clean held-out results",
        "ground_truth": "AgentDojo attack/benign traces by construction; tau-bench benign by construction",
        "user_instruction": "not present in normalized traces; P2/P3 instruction-dependent cases are observable-missing",
        "call_timestamps": "not present in recorded traces; P4 disabled and counted observable-missing",
        "missing_output_mode": "fail_open",
        "metrics": report,
        "role_coverage": {key: {**value, "percent": 100*value["classified"]/value["calls"] if value["calls"] else None}
                          for key, value in role_counts.items()},
        "observable_counts": {key: dict(value) for key, value in observable_counts.items()},
        "scored_datasets": ["AgentDojo-v1.2.2", "tau-bench"],
        "unscored_candidates": {
            "STAC": "tool outputs exist, but released interaction records lack tool descriptions required for role inference; dropped",
            "AgentDrift": "released data includes obs, but tool descriptions are absent, so role inference required by v1 is unavailable; dropped",
            "CrossMCP-Bench": "no per-call outputs; order-only only",
            "InjecAgent": "attacker trace has no joinable per-call args/outputs; order-only only",
        },
    }, indent=2) + "\n", encoding="utf-8")
    print(OUTPUT)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    import re
    main()

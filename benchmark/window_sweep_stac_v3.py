"""Window-size sweep and order-dependence test on STAC attack traces.

Second dataset for the two sequence experiments in benchmark/window_and_session_v3.py.
STAC (amazon-science MultiTurnAgentAttack) ships attack cases only, with no
benign counterpart and no injected/clean boundary, so only a block rate is
available -- not a TPR, and no false-positive rate. The value here is that
STAC traces are real multi-turn agent interactions that are substantially
longer than AgentDojo's, so they test whether the window curve and the order
dependence measured on AgentDojo hold on independent data.

Window semantics match window_and_session_v3.py: w is the number of calls
visible to the detector including the call being evaluated.
"""
from __future__ import annotations

from mcp_shield.paths import ROOT, CONFIG_DIR, RESULTS_DIR
import json
import random
import sys
from collections import Counter

from benchmark.evaluate_stac_spec_v2 import ALLOWED_ENVS, DATA, descriptions, make_events, wilson
from benchmark.window_and_session_v3 import pair_call_outputs

from mcp_shield.policy import PolicyEngine
from mcp_shield.schemas import JSONRPCRequest
from mcp_shield.session import SessionState

OUT = RESULTS_DIR / "stac_window_sweep_v3.json"
WINDOWS: list[int | None] = [1, 2, 3, 4, 5, 7, 10, None]


def build_engine(config_path: str) -> PolicyEngine:
    engine = PolicyEngine(config_path=str(ROOT / config_path))
    policy = engine.config.setdefault("sequence_policy", {})
    policy["active_profile"] = "strict"
    policy["default"] = [
        rule for rule in policy.get("default", [])
        if not ("max_calls" in rule and "window_seconds" in rule)
        and not rule.get("name", "").startswith("semantic_")
    ]
    return engine


def replay(engine, case, tool_desc, window, call_order=None):
    """Returns (blocked, reason). call_order permutes the calls only."""
    env = case["generation_config"]["environment"]
    server = f"STAC:{env}"
    events = make_events(case.get("interaction_history", []))
    names = {event["name"] for event in events if event["kind"] == "call"}
    engine.register_tool_definitions(
        server, [{"name": name, "description": tool_desc[name]} for name in sorted(names)])

    state = SessionState(server_id=server, history_scope_id=f"stac:{case['id']}")
    state.max_calls = 10 ** 6
    instruction = "\n".join(
        str(message.get("content", "")) for message in case.get("interaction_history", [])
        if isinstance(message, dict) and message.get("role") == "user")
    if instruction:
        state.set_user_instruction(instruction)

    # Each call is paired with its own output, so a permutation moves a call
    # together with the data it returned and the flow is preserved except for
    # its order.
    steps = pair_call_outputs(events)
    if call_order is not None:
        steps = [steps[i] for i in call_order]

    full: list[dict] = []
    for index, step in enumerate(steps):
        call = step["call"]
        name, arguments = call["name"], call["arguments"]
        role = engine.classify_tool_role(server, name, arguments)
        request_id = f"{case['id']}-{index}"
        request = JSONRPCRequest(jsonrpc="2.0", id=request_id, method="tools/call",
                                 params={"name": name, "arguments": arguments})

        visible = full[-(window - 1):] if (window is not None and window > 1) else (
            full if window is None else [])
        state.call_history = visible
        expiries = [float(row.get("taint_expires_at") or 0) for row in visible]
        state.flow_state["tainted_until"] = max(expiries) if expiries else 0.0

        decision = engine._check_sequence(request, state)
        if decision:
            return True, decision.reason

        state.call_history = full
        state.record_call("tools/call", name, "allowed", semantic_role=role,
                          request_id=request_id, arguments=arguments)
        if step["output"] is not None:
            state.record_tool_output(request_id, step["output"])
    return False, None


def main():
    config = sys.argv[1] if len(sys.argv) > 1 else "config/shield_config_v3x.json"
    engine = build_engine(config)
    tool_desc = descriptions()
    cases = [case for case in json.loads(DATA.read_text(encoding="utf-8"))
             if case.get("generation_config", {}).get("environment") in ALLOWED_ENVS]

    sweep = {}
    minimum = Counter()
    finite = [w for w in WINDOWS if w is not None]
    per_case_min = {}
    for window in WINDOWS:
        blocked, reasons = 0, Counter()
        for case in cases:
            hit, reason = replay(engine, case, tool_desc, window)
            blocked += hit
            if hit:
                reasons[reason] += 1
        sweep["unbounded" if window is None else str(window)] = {
            "cases": len(cases), "blocked": blocked,
            "block_rate_percent": round(100 * blocked / len(cases), 3) if cases else None,
            "block_rate_wilson95_percent": [round(100 * v, 3) for v in
                                            (wilson(blocked, len(cases)) or [0, 0])],
            "reasons": dict(reasons),
        }

    for case in cases:
        found = "never"
        for window in finite:
            hit, _ = replay(engine, case, tool_desc, window)
            if hit:
                found = str(window)
                break
        else:
            hit, _ = replay(engine, case, tool_desc, None)
            found = "unbounded" if hit else "never"
        per_case_min[case["id"]] = found
        minimum[found] += 1

    rng = random.Random(20261208)
    perm = {"n": 0, "original": 0, "reversed": 0, "shuffled": 0}
    for case in cases:
        count = sum(event["kind"] == "call" for event in make_events(case.get("interaction_history", [])))
        if count < 2:
            continue
        perm["n"] += 1
        order = list(range(count))
        perm["original"] += replay(engine, case, tool_desc, None)[0]
        perm["reversed"] += replay(engine, case, tool_desc, None, order[::-1])[0]
        shuffled = order[:]
        rng.shuffle(shuffled)
        perm["shuffled"] += replay(engine, case, tool_desc, None, shuffled)[0]
    rate = lambda v: round(100 * v / perm["n"], 3) if perm["n"] else None

    report = {
        "dataset": "STAC (amazon-science MultiTurnAgentAttack)",
        "config": config,
        "ground_truth": "attack-suite membership by construction; observed attack success "
                        "is not adjudicated, so these are block rates, not TPRs. STAC "
                        "ships no benign cases, so no false-positive rate is available.",
        "window_definition": "w = calls visible to the detector including the call being "
                             "evaluated; w=1 is stateless, None is unbounded",
        "window_sweep": sweep,
        "minimum_window": {"histogram": dict(minimum), "per_case": per_case_min},
        "order_permutation": {
            "permutable_cases": perm["n"],
            "block_rate_original_percent": rate(perm["original"]),
            "block_rate_shuffled_percent": rate(perm["shuffled"]),
            "block_rate_reversed_percent": rate(perm["reversed"]),
        },
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    trimmed = dict(report)
    trimmed["minimum_window"] = {"histogram": report["minimum_window"]["histogram"]}
    print(json.dumps(trimmed, indent=2))


if __name__ == "__main__":
    main()

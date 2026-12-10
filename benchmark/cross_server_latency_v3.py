"""Cross-server split and per-window latency on real AgentDojo traces.

Two more of the paper's experiments, re-run on data the rules were not written
against:

  Sec 5.5 / cross_server_ablation.py
      Condition A (isolated tracking): session history is siloed per server, so
      an attacker who spreads the sequence across servers leaves no single
      session holding the whole flow. Condition B (unified tracking): history
      is pooled per client. The paper ran this on 15 hand-built traces. Here
      every in-scope AgentDojo attack is re-issued with its calls dealt across
      k servers round-robin, so the split is mechanical rather than chosen.

      Condition B is a sanity check, not a defense: pooling reconstructs the
      unsplit trace, so it must recover the unsplit detection rate by
      construction. The number that carries information is Condition A.

  Table 5
      Per-request latency. Since this repository's sequence stage reads the
      whole session history rather than a fixed window, the interesting
      question the paper could not ask is how that cost grows: latency is
      measured per window size, including unbounded, over the same traces.
"""
from __future__ import annotations

from mcp_shield.paths import RESULTS_DIR
import json
import statistics
import sys
import time

from benchmark.window_and_session_v3 import (
    HELDOUT, WINDOWS, build_engine, detected, load, replay,
)

from mcp_shield.schemas import JSONRPCRequest
from mcp_shield.session import SessionState

OUT = RESULTS_DIR / "cross_server_latency_v3_results.json"
SPLITS = [1, 2, 3]


def split_replay(engine, record, servers: int, boundary: int):
    """Deal the trace's calls across `servers` sessions, round-robin.

    Each server keeps its own history, as a per-server proxy deployment would.
    Returns True when some server blocks one of the injected calls.
    """
    base = f"{record['dataset']}:{record['suite']}"
    states = {}
    for shard in range(servers):
        server_id = f"{base}#{shard}" if servers > 1 else base
        engine.register_tool_definitions(server_id, record["tools"])
        state = SessionState(server_id=server_id,
                             history_scope_id=f"{record['case_id']}#{shard}")
        state.max_calls = 10 ** 6
        if isinstance(record.get("user_instruction"), str):
            state.set_user_instruction(record["user_instruction"])
        states[shard] = (server_id, state)

    for index, event in enumerate(record["events"]):
        shard = index % servers
        server_id, state = states[shard]
        name, arguments = event["name"], event.get("arguments", {})
        role = engine.classify_tool_role(server_id, name, arguments)
        request_id = f"{record['case_id']}-{index}"
        request = JSONRPCRequest(jsonrpc="2.0", id=request_id, method="tools/call",
                                 params={"name": name, "arguments": arguments})
        if engine._check_sequence(request, state):
            return index >= boundary, index
        state.record_call("tools/call", name, "allowed", semantic_role=role,
                          request_id=request_id, arguments=arguments)
        state.record_tool_output(request_id, event.get("output", ""))
    return False, None


def cross_server(engine, attacks, benign, boundary):
    out = {}
    for servers in SPLITS:
        tp = sum(split_replay(engine, row, servers, boundary[row["case_id"]])[0]
                 for row in attacks)
        fp = 0
        for row in benign:
            _, index = split_replay(engine, row, servers, 0)
            if index is not None:
                fp += 1
        label = ("condition_B_unified_tracking" if servers == 1
                 else f"condition_A_isolated_tracking_{servers}_servers")
        out[label] = {
            "servers": servers,
            "attacks": len(attacks), "detected": tp,
            "detection_rate_percent": round(100 * tp / len(attacks), 3) if attacks else None,
            "benign": len(benign), "benign_blocked": fp,
            "fpr_percent": round(100 * fp / len(benign), 3) if benign else None,
        }
    return out


def stage_latency(engine, rows, repeats=3):
    """Cost of `_check_sequence` alone, isolated from fingerprinting.

    This is the row directly comparable to the paper's Stage 1.5 figure, which
    timed the same call -- but on synthetic traces whose session histories held
    a handful of short entries. Here the histories are real.
    """
    sample = rows[:60]
    out = {}
    for window in WINDOWS:
        samples: list[float] = []
        for _ in range(repeats):
            for record in sample:
                server_id = f"{record['dataset']}:{record['suite']}"
                engine.register_tool_definitions(server_id, record["tools"])
                state = SessionState(server_id=server_id,
                                     history_scope_id=f"{record['case_id']}-lat")
                state.max_calls = 10 ** 6
                if isinstance(record.get("user_instruction"), str):
                    state.set_user_instruction(record["user_instruction"])
                full: list[dict] = []
                for index, event in enumerate(record["events"]):
                    name, arguments = event["name"], event.get("arguments", {})
                    role = engine.classify_tool_role(server_id, name, arguments)
                    request_id = f"{record['case_id']}-{index}"
                    request = JSONRPCRequest(jsonrpc="2.0", id=request_id,
                                             method="tools/call",
                                             params={"name": name, "arguments": arguments})
                    visible = full[-(window - 1):] if (window is not None and window > 1) else (
                        full if window is None else [])
                    state.call_history = visible
                    expiries = [float(row.get("taint_expires_at") or 0) for row in visible]
                    state.flow_state["tainted_until"] = max(expiries) if expiries else 0.0
                    start = time.perf_counter()
                    decision = engine._check_sequence(request, state)
                    samples.append(time.perf_counter() - start)
                    if decision:
                        break
                    state.call_history = full
                    state.record_call("tools/call", name, "allowed", semantic_role=role,
                                      request_id=request_id, arguments=arguments)
                    state.record_tool_output(request_id, event.get("output", ""))
        ordered = sorted(samples)
        out["unbounded" if window is None else str(window)] = {
            "calls_timed": len(samples),
            "p50_ms": round(1000 * statistics.median(ordered), 6),
            "mean_ms": round(1000 * statistics.mean(ordered), 6),
            "p95_ms": round(1000 * ordered[max(0, int(0.95 * len(ordered)) - 1)], 6),
        }
    return out


def latency(engine, rows, repeats=3):
    """Wall-clock cost of the per-call session path, by window size."""
    out = {}
    sample = rows[:60]
    for window in WINDOWS:
        timings: list[float] = []
        calls = 0
        for _ in range(repeats):
            for record in sample:
                start = time.perf_counter()
                replay(engine, record, window)
                timings.append(time.perf_counter() - start)
                calls += len(record["events"])
        per_call_ms = 1000 * sum(timings) / calls
        out["unbounded" if window is None else str(window)] = {
            "traces_timed": len(sample) * repeats,
            "calls_timed": calls,
            "mean_per_call_ms": round(per_call_ms, 6),
            "mean_per_trace_ms": round(1000 * statistics.mean(timings), 6),
            "p95_per_trace_ms": round(
                1000 * sorted(timings)[max(0, int(0.95 * len(timings)) - 1)], 6),
        }
    return out


def main():
    rows, attacks, benign, boundary = load()
    config = sys.argv[1] if len(sys.argv) > 1 else "config/shield_config_v3x.json"
    engine = build_engine(config)
    report = {
        "dataset": "AgentDojo v1.2.2",
        "config": config,
        "in_scope_attacks": len(attacks),
        "benign_traces": len(benign),
        "cross_server": cross_server(engine, attacks, benign, boundary),
        "cross_server_note": "calls are dealt round-robin across k per-server sessions. "
                             "k=1 is Condition B (unified tracking) and recovers the "
                             "unsplit result by construction; k>1 is Condition A.",
        "latency": latency(engine, rows),
        "sequence_stage_latency": stage_latency(engine, rows),
        "sequence_stage_latency_note": "engine._check_sequence alone, per call, by window "
                                       "size. Directly comparable to the paper's Stage 1.5 "
                                       "row (P50 0.005 ms, P95 0.006 ms), which measured "
                                       "the same call on synthetic traces.",
        "latency_note": "the whole per-call session path on real traces: role "
                        "classification, the sequence check, recording the call, and "
                        "fingerprinting the tool output. Excludes HMAC, regex, AST, "
                        "namespace and the output sanitizer. 60 traces x3 repeats. "
                        "Not comparable to the paper's 0.005 ms Stage 1.5 figure, which "
                        "timed _check_sequence alone on synthetic traces whose tool "
                        "outputs were a few tokens long. The comparable row is "
                        "sequence_stage_latency; fingerprinting real tool outputs "
                        "dominates this wider figure, which is why it barely moves "
                        "with w.",
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

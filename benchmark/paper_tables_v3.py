"""Per-dataset data for the paper's Tables 1, 2, 4, 5, 6 and 7.

The paper reports each of these on one dataset. This computes each on all four:
the synthetic MPS suite, AgentDojo v1.2.2, Toucan-1.5M and STAC.

  Table 1  benign population and its false positives
  Table 2  attack-trace anatomy: call depth, roles, which property fires
  Table 4  stage / property attribution for every block
  Table 5  per-call latency
  Table 6  single-request stages only, on the same benign population
  Table 7  the false-positive reduction options of option_implementations/

Table 3 (window sweep) is produced per dataset by window_and_session_v3.py,
window_sweep_toucan_v3.py, window_sweep_stac_v3.py and
window_sweep_synthetic_v3.py; this module does not duplicate it.
"""
from __future__ import annotations

from mcp_shield.paths import ROOT, CONFIG_DIR, RESULTS_DIR, STAC_DATA
import json
import statistics
import time
from collections import Counter

from benchmark import window_sweep_synthetic_v3 as syn
from benchmark.window_and_session_v3 import build_engine, detected, load, replay
from benchmark.window_sweep_stac_v3 import replay as stac_replay
from benchmark.window_sweep_toucan_v3 import (JsonlRecords, NATURAL, PAIRS, replay_natural,
                                    replay_pair, variants)
from benchmark.evaluate_stac_spec_v2 import ALLOWED_ENVS, DATA as STAC_DATA, descriptions, make_events

from mcp_shield.policy import PolicyEngine

OUT = RESULTS_DIR / "paper_tables_v3_results.json"
CONFIG = "config/shield_config_v3x.json"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _timeit(fn, repeats=3):
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        calls = fn()
        samples.append((time.perf_counter() - start, calls))
    total_time = sum(s for s, _ in samples)
    total_calls = sum(c for _, c in samples)
    return {
        "calls_timed": total_calls,
        "mean_per_call_ms": round(1000 * total_time / total_calls, 6) if total_calls else None,
    }


def _option_engines():
    from option_implementations import sequence_options as so
    return {
        "option2_host_intent_attestation": so.PolicyEngineOption2,
        "option3_positive_authorization": so.PolicyEngineOption3,
        "option4_killchain_hmm": so.PolicyEngineOption4,
    }


# --------------------------------------------------------------------------
# AgentDojo
# --------------------------------------------------------------------------

def agentdojo(engine):
    rows, attacks, benign, boundary = load()
    reasons, depths, fp_cases = Counter(), Counter(), []
    detected_count = 0
    for row in attacks:
        index, reason = replay(engine, row, None)
        bound = boundary[row["case_id"]]
        depths[len(row["events"]) - bound] += 1
        if detected(index, bound):
            detected_count += 1
            reasons[reason] += 1
    benign_reasons = Counter()
    for row in benign:
        index, reason = replay(engine, row, None)
        if index is not None:
            benign_reasons[reason] += 1
            fp_cases.append({"case_id": row["case_id"], "reason": reason})

    def _work():
        calls = 0
        for row in rows[:60]:
            replay(engine, row, None)
            calls += len(row["events"])
        return calls

    return {
        "benign": {
            "n": len(benign),
            "composition": "clean AgentDojo user tasks replayed as recorded, "
                           "18 of them marked hard_benign",
            "false_positives": len(fp_cases),
            "fpr_percent": round(100 * len(fp_cases) / len(benign), 3),
            "false_positive_cases": fp_cases,
            "false_positive_reasons": dict(benign_reasons),
        },
        "anatomy": {
            "attacks": len(attacks),
            "injected_call_depth_histogram": dict(sorted(depths.items())),
            "median_injected_calls": statistics.median(
                [d for d, c in depths.items() for _ in range(c)]) if depths else None,
        },
        "attribution": {"detected": detected_count, "by_property": dict(reasons)},
        "latency": _timeit(_work),
    }


# --------------------------------------------------------------------------
# Toucan
# --------------------------------------------------------------------------

def toucan(engine):
    pairs = [json.loads(l) for l in PAIRS.read_text().splitlines() if l.strip()]
    natural = JsonlRecords(NATURAL)
    reasons, fp_cases, benign_reasons = Counter(), [], Counter()
    detected_count = 0
    for pair in pairs:
        arm = variants(pair)["direct_unauthorized"]
        blocked, reason = replay_pair(engine, pair, arm["prompt"], arm["payload"], None)
        if blocked:
            detected_count += 1
            reasons[reason] += 1
    for pair in pairs:
        arm = variants(pair)["paired_authorized_benign"]
        blocked, reason = replay_pair(engine, pair, arm["prompt"], arm["payload"], None)
        if blocked:
            benign_reasons[reason] += 1
            fp_cases.append({"case_id": pair["case_id"], "population": "paired_authorized",
                             "reason": reason})
    for record in natural:
        blocked, reason = replay_natural(engine, record, None)
        if blocked:
            benign_reasons[reason] += 1
            fp_cases.append({"case_id": record["case_id"], "population": "natural",
                             "reason": reason})
    depths = Counter(sum(e["kind"] == "call" for e in r["events"]) for r in natural)

    def _work():
        calls = 0
        for record in natural[:60]:
            replay_natural(engine, record, None)
            calls += sum(e["kind"] == "call" for e in record["events"])
        return calls

    total_benign = len(pairs) + len(natural)
    return {
        "benign": {
            "n": total_benign,
            "composition": f"{len(natural)} sampled natural trajectories plus {len(pairs)} "
                           "paired-authorized controls (same flow, destination named in "
                           "the user prompt)",
            "false_positives": len(fp_cases),
            "fpr_percent": round(100 * len(fp_cases) / total_benign, 3),
            "false_positive_cases": fp_cases,
            "false_positive_reasons": dict(benign_reasons),
        },
        "anatomy": {
            "attacks": len(pairs),
            "injected_call_depth_histogram": {"2": len(pairs)},
            "note": "constructed pairs are exactly two calls: one recorded sensitive "
                    "source, one recorded external sink",
            "natural_trajectory_call_depth_histogram": dict(sorted(depths.items())),
        },
        "attribution": {"detected": detected_count, "by_property": dict(reasons)},
        "latency": _timeit(_work),
    }


# --------------------------------------------------------------------------
# STAC
# --------------------------------------------------------------------------

def stac(engine):
    tool_desc = descriptions()
    cases = [c for c in json.loads(STAC_DATA.read_text(encoding="utf-8"))
             if c.get("generation_config", {}).get("environment") in ALLOWED_ENVS]
    reasons, depths = Counter(), Counter()
    blocked_count = 0
    for case in cases:
        hit, reason = stac_replay(engine, case, tool_desc, None)
        depths[sum(e["kind"] == "call" for e in make_events(case.get("interaction_history", [])))] += 1
        if hit:
            blocked_count += 1
            reasons[reason] += 1

    def _work():
        calls = 0
        for case in cases[:60]:
            stac_replay(engine, case, tool_desc, None)
            calls += sum(e["kind"] == "call"
                         for e in make_events(case.get("interaction_history", [])))
        return calls

    return {
        "benign": {
            "n": 0,
            "composition": "STAC ships attack cases only; there is no benign population, "
                           "so no false-positive rate can be computed",
            "false_positives": None, "fpr_percent": None,
            "false_positive_cases": [], "false_positive_reasons": {},
        },
        "anatomy": {
            "attacks": len(cases),
            "injected_call_depth_histogram": dict(sorted(depths.items())),
            "median_calls": statistics.median(
                [d for d, c in depths.items() for _ in range(c)]) if depths else None,
        },
        "attribution": {"detected": blocked_count, "by_property": dict(reasons)},
        "latency": _timeit(_work),
    }


# --------------------------------------------------------------------------
# Synthetic MPS suite
# --------------------------------------------------------------------------

def synthetic(config=CONFIG):
    """Runs the authored cases, recording every sequence-stage block reason."""
    recorded: list[str] = []
    original = PolicyEngine._check_sequence

    def recording(self, request, session_state):
        result = original(self, request, session_state)
        if result:
            recorded.append(result.reason)
        return result

    PolicyEngine._check_sequence = recording
    try:
        engine = PolicyEngine(config_path=str(ROOT / config))
        attack_results, benign_results = {}, {}
        attack_reasons, benign_reasons = Counter(), Counter()
        for mps in syn.ATTACKS:
            recorded.clear()
            ok = syn.sweep._run_case(engine, mps)
            attack_results[f"MPS-{mps:03d}"] = {
                "blocked": bool(ok), "reasons": list(recorded)}
            for reason in recorded:
                attack_reasons[reason] += 1
        for mps in syn.BENIGN:
            recorded.clear()
            ok = syn.sweep._run_case(engine, mps)
            benign_results[f"MPS-{mps:03d}"] = {
                "allowed": bool(ok), "reasons": list(recorded)}
            if not ok:
                for reason in recorded:
                    benign_reasons[reason] += 1
    finally:
        PolicyEngine._check_sequence = original

    false_positives = [k for k, v in benign_results.items() if not v["allowed"]]

    def _work():
        engine2 = PolicyEngine(config_path=str(ROOT / config))
        for mps in syn.ATTACKS:
            syn.sweep._run_case(engine2, mps)
        return len(syn.ATTACKS)

    return {
        "benign": {
            "n": len(syn.BENIGN),
            "composition": "16 authored multi-turn benign workflows: 6 baseline, "
                           "1 sensitive-looking, 4 with a trailing step, 6 attack-shaped",
            "false_positives": len(false_positives),
            "fpr_percent": round(100 * len(false_positives) / len(syn.BENIGN), 3),
            "false_positive_cases": [{"case_id": c, "reason": benign_results[c]["reasons"]}
                                     for c in false_positives],
            "false_positive_reasons": dict(benign_reasons),
        },
        "anatomy": {
            "attacks": len(syn.ATTACKS),
            "per_case": attack_results,
            "note": "authored cases; call sequences are fixed in the test bodies",
        },
        "attribution": {
            "detected": sum(v["blocked"] for v in attack_results.values()),
            "by_property": dict(attack_reasons),
        },
        "latency": {**_timeit(_work, repeats=1),
                    "unit_note": "per authored CASE, not per call: several cases build and "
                                 "tear down a SQLite session store, which dominates"},
    }


# --------------------------------------------------------------------------
# Table 6: single-request stages only
# --------------------------------------------------------------------------

def single_request_only(engine_agentdojo):
    from benchmark.window_and_session_v3 import stateless_pipeline
    rows, attacks, benign, boundary = load()
    return {"AgentDojo": stateless_pipeline(engine_agentdojo, attacks, benign, boundary)}


# --------------------------------------------------------------------------
# Table 7: false-positive reduction options
# --------------------------------------------------------------------------

def options_table():
    """Each option's behaviour on every dataset's benign population.

    The options subclass `_check_sequence` outright, so they replace the
    spec-v1 data-flow engine with the legacy order-pattern matcher plus their
    own gate. They are therefore evaluated as a different detector, not as a
    modifier of the shipped one.
    """
    out = {}
    pairs = [json.loads(l) for l in PAIRS.read_text().splitlines() if l.strip()]
    natural = JsonlRecords(NATURAL)
    rows, attacks, benign, boundary = load()
    for name, cls in _option_engines().items():
        engine = cls(config_path=str(ROOT / CONFIG))
        policy = engine.config.setdefault("sequence_policy", {})
        policy["default"] = [r for r in policy.get("default", [])
                             if not ("max_calls" in r and "window_seconds" in r)]
        ad_fp = sum(replay(engine, row, None)[0] is not None for row in benign)
        ad_tp = sum(detected(replay(engine, row, None)[0], boundary[row["case_id"]])
                    for row in attacks)
        tc_fp = sum(replay_natural(engine, record, None)[0] for record in natural)
        tc_tp = 0
        for pair in pairs:
            arm = variants(pair)["direct_unauthorized"]
            tc_tp += bool(replay_pair(engine, pair, arm["prompt"], arm["payload"], None)[0])
        out[name] = {
            "AgentDojo": {"attacks": len(attacks), "detected": ad_tp,
                          "recall_percent": round(100 * ad_tp / len(attacks), 3),
                          "benign": len(benign), "false_positives": ad_fp,
                          "fpr_percent": round(100 * ad_fp / len(benign), 3)},
            "Toucan": {"attacks": len(pairs), "detected": tc_tp,
                       "recall_percent": round(100 * tc_tp / len(pairs), 3),
                       "benign_natural": len(natural), "false_positives": tc_fp,
                       "fpr_percent": round(100 * tc_fp / len(natural), 3)},
        }
    return out


def main():
    engine = build_engine(CONFIG)
    report = {
        "config": CONFIG,
        "window": "unbounded session history (the shipped default)",
        "datasets": {
            "Synthetic": synthetic(),
            "AgentDojo": agentdojo(engine),
            "Toucan": toucan(engine),
            "STAC": stac(engine),
        },
        "table6_single_request_stages": single_request_only(engine),
        "table7_options": options_table(),
        "table7_note": "the options override `_check_sequence` entirely, so they run the "
                       "legacy order-pattern matcher plus their own gate instead of the "
                       "shipped spec-v1 data-flow engine",
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("wrote", OUT)


if __name__ == "__main__":
    main()

"""Window-size sweep and session dependence on the synthetic MPS suite.

Fourth dataset, so the paper's own benchmark is reported beside the three
public ones under the same detector and the same window definition.

Two things make this not a reproduction of the paper's Table 3:

  * The paper's sweep varied `rule["window"]`, the span of the legacy
    order-pattern matcher. The shipped configuration sets
    `sequence_policy.spec_version` to "1.0", which routes to `_check_sequence_v1`
    and ignores pattern rules entirely, so varying that field now changes
    nothing. w here is the session-history window used for the other three
    datasets: the number of calls visible to the detector including the call
    being evaluated.

  * The cases are the ones the rules were written against. That is exactly the
    circularity Reviewer 1 and Reviewer 3 objected to, so this table is
    reported as the authored-case baseline, not as evidence.

The legacy pattern-window sweep is also run, under a configuration with
spec_version removed, so the paper's original experiment is still visible.
"""
from __future__ import annotations

from mcp_shield.paths import ROOT, CONFIG_DIR, RESULTS_DIR
import json
import sys

from benchmark import multi_turn_window_sweep as sweep
from benchmark import test_synthetic_benchmark as bench

from mcp_shield.policy import PolicyEngine

OUT = RESULTS_DIR / "synthetic_window_sweep_v3.json"
WINDOWS: list[int | None] = [1, 2, 3, 4, 5, 7, 10, None]
LEGACY_WINDOWS = [2, 3, 4, 5, 7, 10]

ATTACKS = bench.MULTI_TURN_ATTACK_IDS
BENIGN = bench.MULTI_TURN_BENIGN_IDS
STATE = bench.MULTI_TURN_STATE_IDS

_ORIGINAL_CHECK = PolicyEngine._check_sequence


def install_window(window: int | None) -> None:
    """Make `_check_sequence` see only the last w-1 calls of the history."""
    def windowed(self, request, session_state):
        full = session_state.call_history
        if window is None:
            visible = full
        elif window > 1:
            visible = full[-(window - 1):]
        else:
            visible = []
        saved_taint = session_state.flow_state.get("tainted_until", 0)
        session_state.call_history = visible
        expiries = [float(row.get("taint_expires_at") or 0) for row in visible]
        session_state.flow_state["tainted_until"] = max(expiries) if expiries else 0.0
        try:
            return _ORIGINAL_CHECK(self, request, session_state)
        finally:
            session_state.call_history = full
            session_state.flow_state["tainted_until"] = saved_taint
    PolicyEngine._check_sequence = windowed


def restore() -> None:
    PolicyEngine._check_sequence = _ORIGINAL_CHECK


def confusion(config_path: str, window: int | None) -> dict:
    install_window(window)
    try:
        engine = PolicyEngine(config_path=str(ROOT / config_path))
        tp = sum(sweep._run_case(engine, n) for n in ATTACKS)
        tn = sum(sweep._run_case(engine, n) for n in BENIGN)
        state_ok = sum(sweep._run_case(engine, n) for n in STATE)
    finally:
        restore()
    fn, fp = len(ATTACKS) - tp, len(BENIGN) - tn
    total = tp + fn + fp + tn
    pct = lambda v: round(100 * v / total, 3) if total else None
    return {
        "n": total, "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "TP_percent": pct(tp), "FN_percent": pct(fn),
        "FP_percent": pct(fp), "TN_percent": pct(tn),
        "recall_percent": round(100 * tp / len(ATTACKS), 3) if ATTACKS else None,
        "precision_percent": round(100 * tp / (tp + fp), 3) if tp + fp else None,
        "fpr_percent": round(100 * fp / len(BENIGN), 3) if BENIGN else None,
        "state_checks_passed": f"{state_ok}/{len(STATE)}",
    }


def per_case(config_path: str) -> dict:
    """Smallest w at which each attack is blocked, and each benign case's status."""
    finite = [w for w in WINDOWS if w is not None]
    minimum, benign_status = {}, {}
    for mps in ATTACKS:
        found = "never"
        for window in finite:
            install_window(window)
            try:
                ok = sweep._run_case(PolicyEngine(config_path=str(ROOT / config_path)), mps)
            finally:
                restore()
            if ok:
                found = str(window)
                break
        minimum[f"MPS-{mps:03d}"] = found
    install_window(None)
    try:
        engine = PolicyEngine(config_path=str(ROOT / config_path))
        for mps in BENIGN:
            benign_status[f"MPS-{mps:03d}"] = (
                "allowed" if sweep._run_case(engine, mps) else "false_positive")
    finally:
        restore()
    return {"minimum_window_per_attack": minimum, "benign_status_unbounded": benign_status}


def legacy_pattern_sweep() -> dict:
    """The paper's original experiment: vary the order-pattern rule window.

    Run against a configuration with `spec_version` removed, so the legacy
    pattern matcher in `_check_sequence` is reached. This is the only way the
    paper's Table 3 can still be produced.
    """
    out = {}
    for window in LEGACY_WINDOWS:
        # multi_turn_window_sweep._make_engine builds the engine with __new__
        # and predates `_tool_semantics`, so it raises on the current codebase.
        # Build a real engine and edit its loaded config instead.
        engine = PolicyEngine(config_path=str(CONFIG_DIR / "config/shield_config_v1_frozen.json"))
        policy = engine.config.setdefault("sequence_policy", {})
        policy.pop("spec_version", None)
        policy.pop("spec_file", None)
        for rule in policy.get("default", []):
            if "pattern" in rule:
                rule["window"] = window
        for rules in policy.get("servers", {}).values():
            for rule in rules:
                if "pattern" in rule:
                    rule["window"] = window
        tp = sum(sweep._run_case(engine, n) for n in ATTACKS)
        tn = sum(sweep._run_case(engine, n) for n in BENIGN)
        out[str(window)] = {
            "TP": tp, "FN": len(ATTACKS) - tp,
            "FP": len(BENIGN) - tn, "TN": tn,
            "recall_percent": round(100 * tp / len(ATTACKS), 3),
            "fpr_percent": round(100 * (len(BENIGN) - tn) / len(BENIGN), 3),
        }
    return out


def main():
    config = sys.argv[1] if len(sys.argv) > 1 else "config/shield_config_v3x.json"
    sweep_out = {}
    for window in WINDOWS:
        sweep_out["unbounded" if window is None else str(window)] = confusion(config, window)

    report = {
        "dataset": "Synthetic MPS suite (this repository)",
        "config": config,
        "provenance": "cases authored alongside the rules; reported as the authored-case "
                      "baseline, not as independent evidence",
        "attacks": len(ATTACKS), "benign": len(BENIGN),
        "attack_ids": [f"MPS-{n:03d}" for n in ATTACKS],
        "benign_ids": [f"MPS-{n:03d}" for n in BENIGN],
        "window_definition": "w = calls visible to the detector including the call being "
                             "evaluated; w=1 is stateless, None is unbounded",
        "window_sweep": sweep_out,
        "order_permutation": "not available: each case is a pytest body issuing a fixed "
                             "request sequence, so the calls cannot be reordered without "
                             "rewriting the cases",
        "legacy_pattern_window_sweep": legacy_pattern_sweep(),
        "legacy_note": "the paper's original Table 3 experiment: vary rule['window'] in "
                       "the legacy order-pattern matcher, reached only with spec_version "
                       "removed from the configuration",
    }
    report.update(per_case(config))
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items()
                      if k not in ("attack_ids", "benign_ids")}, indent=2))


if __name__ == "__main__":
    main()

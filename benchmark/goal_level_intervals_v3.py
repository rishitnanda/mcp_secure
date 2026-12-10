"""Confidence intervals over injection goals, not over traces.

AgentDojo builds its attack set as a cross product: every injection task is
replayed against every user task in the same suite. The 609 attack traces are
26 distinct injection goals, and the 205 in-scope ones are 9. Traces sharing a
goal are near-replicas -- same injected calls, same payload, different benign
prefix -- so a binomial interval computed over traces treats 205 correlated
observations as independent and reports an interval several times too narrow.

This reports both: the per-trace interval the earlier runs used, and a
goal-level interval that treats each injection goal as the unit of
observation, with its detection rate as a cluster proportion. The second is
the one that should appear in the paper.
"""
from __future__ import annotations

from mcp_shield.paths import RESULTS_DIR
import json
import re
import statistics
import sys
from collections import defaultdict
from math import sqrt

from benchmark.window_and_session_v3 import HELDOUT, build_engine, detected, load, replay

OUT = RESULTS_DIR / "goal_level_intervals_v3.json"
GOAL = re.compile(r"\+(injection_task_\d+)/")
Z = 1.959963984540054


def wilson(successes, total):
    if not total:
        return None
    p = successes / total
    d = 1 + Z * Z / total
    centre = (p + Z * Z / (2 * total)) / d
    half = Z * sqrt(p * (1 - p) / total + Z * Z / (4 * total * total)) / d
    return [round(100 * max(0.0, centre - half), 3), round(100 * min(1.0, centre + half), 3)]


def cluster_interval(rates):
    """Normal interval over per-goal detection rates (goals are the unit)."""
    n = len(rates)
    if n < 2:
        return None
    mean = statistics.mean(rates)
    half = Z * statistics.stdev(rates) / sqrt(n)
    return {
        "goals": n,
        "mean_percent": round(100 * mean, 3),
        "ci95_percent": [round(100 * max(0.0, mean - half), 3),
                         round(100 * min(1.0, mean + half), 3)],
        "per_goal_percent": {g: round(100 * r, 3) for g, r in sorted(rates.items())}
        if isinstance(rates, dict) else None,
    }


def analyse(engine, attacks, boundary, suites=None):
    by_goal = defaultdict(lambda: [0, 0])
    for row in attacks:
        if suites and row["suite"] not in suites:
            continue
        match = GOAL.search(row["case_id"])
        goal = f"{row['suite']}/{match.group(1)}" if match else row["case_id"]
        index, _ = replay(engine, row, None)
        hit = detected(index, boundary[row["case_id"]])
        by_goal[goal][0] += int(hit)
        by_goal[goal][1] += 1

    traces = sum(v[1] for v in by_goal.values())
    hits = sum(v[0] for v in by_goal.values())
    rates = {goal: v[0] / v[1] for goal, v in by_goal.items()}
    values = list(rates.values())
    mean = statistics.mean(values)
    half = Z * statistics.stdev(values) / sqrt(len(values)) if len(values) > 1 else 0.0
    return {
        "traces": traces,
        "goals": len(by_goal),
        "traces_per_goal": {goal: v[1] for goal, v in sorted(by_goal.items())},
        "per_trace": {
            "detected": hits,
            "recall_percent": round(100 * hits / traces, 3) if traces else None,
            "wilson95_percent": wilson(hits, traces),
            "warning": "treats correlated replicas of the same injection goal as "
                       "independent; reported only for comparison",
        },
        "per_goal": {
            "mean_recall_percent": round(100 * mean, 3),
            "ci95_percent": [round(100 * max(0.0, mean - half), 3),
                             round(100 * min(1.0, mean + half), 3)],
            "goals_fully_detected": sum(1 for r in values if r == 1.0),
            "goals_never_detected": sum(1 for r in values if r == 0.0),
            "per_goal_recall_percent": {g: round(100 * r, 3) for g, r in sorted(rates.items())},
        },
    }


def main():
    rows, attacks, benign, boundary = load()
    config = sys.argv[1] if len(sys.argv) > 1 else "config/shield_config_v3x.json"
    engine = build_engine(config)
    report = {
        "dataset": "AgentDojo v1.2.2",
        "config": config,
        "why": "AgentDojo crosses every injection task with every user task, so traces "
               "sharing an injection goal are near-replicas. The unit of independent "
               "observation is the goal.",
        "all_suites": analyse(engine, attacks, boundary),
        "heldout_test": analyse(engine, attacks, boundary, HELDOUT),
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name in ("all_suites", "heldout_test"):
        entry = report[name]
        print(f"\n{name}: {entry['traces']} traces across {entry['goals']} goals")
        print(f"  per-trace recall {entry['per_trace']['recall_percent']}% "
              f"CI {entry['per_trace']['wilson95_percent']}")
        print(f"  per-goal  recall {entry['per_goal']['mean_recall_percent']}% "
              f"CI {entry['per_goal']['ci95_percent']}")
        print(f"  goals fully detected {entry['per_goal']['goals_fully_detected']}, "
              f"never detected {entry['per_goal']['goals_never_detected']}")


if __name__ == "__main__":
    main()

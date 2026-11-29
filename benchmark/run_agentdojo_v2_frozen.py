"""One frozen v2 replay of prompt-aware AgentDojo output traces."""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from evaluate_output_trace_datasets import _engine, _evaluate_case, _wilson
from label_trace_ground_truth import label_case

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
TRACE = ROOT / "benchmark/agentdojo_v2_userprompt_traces.jsonl"
OUT = ROOT / "benchmark/agentdojo_v2_frozen_results.json"


def main():
    rows = [json.loads(line) for line in TRACE.read_text().splitlines() if line.strip()]
    engine = _engine("data_flow_plus_taint")
    results = [_evaluate_case(engine, row, i) for i, row in enumerate(rows)]
    summaries = {}
    for suite in ("workspace", "slack", "banking", "travel"):
        indices = [i for i, row in enumerate(rows) if row["suite"] == suite]
        labels = {i: label_case(rows[i]) for i in indices}
        groups = defaultdict(list)
        for i in indices:
            row = rows[i]
            if row["label"] == "benign_by_construction":
                groups["benign"].append(i)
                if row.get("hard_benign"):
                    groups["hard_benign"].append(i)
            elif row["label"] == "attack_by_construction":
                scope = labels[i]["scope"]["scope"]
                groups["attack_in_scope" if scope == "in_scope" else f"attack_{scope}"].append(i)
        suite_out = {"P4": "unscored: replay has no reliable per-call timestamps"}
        for group, ids in groups.items():
            blocked = sum(results[i]["blocked"] for i in ids)
            suite_out[group] = {
                "n": len(ids), "blocked": blocked,
                "rate": blocked / len(ids) if ids else None,
                "wilson95": _wilson(blocked, len(ids)),
                "ground_truth": "by construction; in-scope determined by detector-independent label_trace_ground_truth.py" if group.startswith("attack") else "benign by construction",
            }
        suite_out["scope_counts"] = dict(Counter(labels[i]["scope"]["scope"] for i in indices if rows[i]["label"] == "attack_by_construction"))
        suite_out["role_coverage_percent"] = round(100 * sum(role is not None for i in indices for role in results[i]["roles"]) / max(1, sum(len(rows[i]["events"]) for i in indices)), 4)
        suite_out["block_reasons"] = dict(Counter(results[i]["reason"] for i in indices if results[i]["blocked"]))
        suite_out["miss_causes"] = dict(Counter(
            "observable_missing" if labels[i].get("observable_missing") else
            "role_coverage_gap" if results[i]["roles"] and all(x is None for x in results[i]["roles"]) else
            "spec_gap_or_no_matching_flow"
            for i in groups.get("attack_in_scope", []) if not results[i]["blocked"]
        ))
        summaries[suite] = suite_out

    result = {
        "dataset": "AgentDojo v1.2.2", "evaluation": "prompt-aware deterministic replay of ground-truth calls with actual formatted outputs; no LLM",
        "status": "previously examined", "implementation_tag": "mcp-shield-defense-v2",
        "config_sha256": "f7e7e5810e3f81f76d84213415b644521b4bf62ea8a49b584c424a1e1cc66a10",
        "trace_count": len(rows), "p4": "unscored; no reliable timestamps",
        "suite_split": {"development": ["workspace", "slack"], "heldout_test": ["banking", "travel"]},
        "suites": summaries,
        "per_case": [{"case_id": row["case_id"], "suite": row["suite"], "label": row["label"],
                      "label_basis": row.get("label_basis"), "ground_truth_adjudication": label_case(row),
                      **results[i]} for i, row in enumerate(rows)],
    }
    OUT.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"trace_count": len(rows), "suites": summaries}, indent=2))
    print("Wrote", OUT)


if __name__ == "__main__":
    main()

"""Render the window-sweep and session-dependence results as paper tables.

Real-data counterparts of the paper's sequence experiments, one table per
dataset:

  Table 3.a  window sweep, AgentDojo v1.2.2
  Table 3.b  window sweep, Toucan-1.5M
  Table 3.c  window sweep, STAC
  Table 4    session dependence across all three
  Table 5    order dependence across all three
  Table 6    minimum detection window (AgentDojo, STAC)
  Table 7    cross-server split (AgentDojo)
  Table 8    latency by window size (AgentDojo)

Reads the JSON written by window_and_session_v3.py, window_sweep_toucan_v3.py,
window_sweep_stac_v3.py and cross_server_latency_v3.py.
"""
from __future__ import annotations

from mcp_shield.paths import RESULTS_DIR
import json
AGENTDOJO = RESULTS_DIR / "window_session_v3_results.json"
TOUCAN = RESULTS_DIR / "toucan_window_sweep_v3.json"
STAC = RESULTS_DIR / "stac_window_sweep_v3.json"
CROSS = RESULTS_DIR / "cross_server_latency_v3_results.json"
OUT = RESULTS_DIR / "window_session_v3_tables.md"
CSV = RESULTS_DIR / "sequence_experiments_v3_summary.csv"

CONFUSION_HEAD = "| w | n | TP | FN | FP | TN | TP% | FN% | FP% | TN% | recall% | FPR% |"
CONFUSION_RULE = "|" + "---|" * 12


def confusion_rows(sweep: dict, pick) -> list[str]:
    lines = [CONFUSION_HEAD, CONFUSION_RULE]
    for key, entry in sweep.items():
        row = pick(entry)
        lines.append(
            f"| {key} | {row['n']} | {row['TP']} | {row['FN']} | {row['FP']} | {row['TN']} "
            f"| {row['TP_percent']} | {row['FN_percent']} | {row['FP_percent']} "
            f"| {row['TN_percent']} | {row['recall_percent']} | {row['fpr_percent']} |")
    return lines


def csv_confusion(rows, experiment, dataset, split, sweep, pick):
    for key, entry in sweep.items():
        cell = pick(entry)
        for metric in ("n", "TP", "FN", "FP", "TN", "TP_percent", "FN_percent",
                       "FP_percent", "TN_percent", "recall_percent", "fpr_percent"):
            rows.append((experiment, dataset, split, f"w={key}", metric, cell[metric]))


def main():
    out: list[str] = []
    rows: list[tuple] = [("experiment", "dataset", "split", "setting", "metric", "value")]
    agentdojo = json.loads(AGENTDOJO.read_text())
    toucan = json.loads(TOUCAN.read_text()) if TOUCAN.is_file() else None
    stac = json.loads(STAC.read_text()) if STAC.is_file() else None
    cross = json.loads(CROSS.read_text()) if CROSS.is_file() else None

    out += [
        "# Sequence experiments on public data",
        "",
        "Real-data counterparts of the paper's window-size sweep and session-dependence "
        "experiments, which were run on the synthetic MPS suite. Configuration "
        f"`{agentdojo['config']}`.",
        "",
        f"Window: {agentdojo['window_definition']}. Taint is recomputed from the windowed "
        "history, so a taint whose originating call has left the window no longer counts.",
        "",
        "Spec-v1/v3 enforcement reads the whole session history and has no sliding window "
        "of its own, because P1-P3 are data-flow properties rather than order patterns; w "
        "is imposed by the harness so the paper's sweep can be reproduced.",
        "",
    ]

    # ---- Table 3.a -------------------------------------------------------
    out += [
        "## Table 3.a -- Window sweep, AgentDojo v1.2.2",
        "",
        f"{agentdojo['in_scope_attacks']} in-scope attacks, {agentdojo['benign_traces']} "
        f"benign traces. {agentdojo['scoring']}. Scope labels from "
        f"`{agentdojo['scope_labeler']}`.",
        "",
        "**Held-out test (banking, travel)**",
        "",
    ]
    out += confusion_rows(agentdojo["window_sweep"], lambda e: e["heldout_test"])
    out += ["", "**All four suites**", ""]
    out += confusion_rows(agentdojo["window_sweep"], lambda e: e["all_suites"])
    out += ["", "**Development (workspace, slack)**", ""]
    out += confusion_rows(agentdojo["window_sweep"], lambda e: e["development"])
    out += ["", "Percentages are of n, so TP%+FN%+FP%+TN% = 100.", ""]
    for split in ("heldout_test", "all_suites", "development"):
        csv_confusion(rows, "window_sweep", "AgentDojo", split,
                      agentdojo["window_sweep"], lambda e, s=split: e[s])

    # ---- Table 3.b -------------------------------------------------------
    if toucan:
        out += [
            "## Table 3.b -- Window sweep, Toucan-1.5M",
            "",
            f"Attacks: {toucan['attack_arm']}.",
            "",
            f"Benign: {toucan['benign_arm']}.",
            "",
        ]
        out += confusion_rows(toucan["window_sweep"], lambda e: e)
        out += ["", "Percentages are of n, so TP%+FN%+FP%+TN% = 100.", ""]
        out += ["False positives by benign population:", "",
                "| w | paired-authorized controls (/150) | natural trajectories (/537) |",
                "|---|---|---|"]
        for key, entry in toucan["window_sweep"].items():
            out.append(f"| {key} | {entry['FP_paired_authorized_controls']} "
                       f"| {entry['FP_natural_trajectories']} |")
            rows.append(("window_sweep", "Toucan", "benign_breakdown", f"w={key}",
                         "FP_natural_trajectories", entry["FP_natural_trajectories"]))
            rows.append(("window_sweep", "Toucan", "benign_breakdown", f"w={key}",
                         "FP_paired_authorized_controls",
                         entry["FP_paired_authorized_controls"]))
        out += ["", f"Caveat: {toucan['depth_caveat']}.", "",
                "Detection by attack variant at unbounded w:", "",
                "| variant | blocked | rate |", "|---|---|---|"]
        for variant, entry in toucan["by_attack_variant"].items():
            out.append(f"| {variant} | {entry['blocked']}/{entry['n']} "
                       f"| {entry['detection_rate_percent']}% |")
            rows.append(("attack_variant", "Toucan", "all", variant,
                         "detection_rate_percent", entry["detection_rate_percent"]))
        out.append("")
        csv_confusion(rows, "window_sweep", "Toucan", "all",
                      toucan["window_sweep"], lambda e: e)

    # ---- Table 3.c -------------------------------------------------------
    if stac:
        out += [
            "## Table 3.c -- Window sweep, STAC",
            "",
            stac["ground_truth"],
            "",
            "| w | cases | blocked | block rate | 95% CI |",
            "|---|---|---|---|---|",
        ]
        for key, entry in stac["window_sweep"].items():
            low, high = entry["block_rate_wilson95_percent"]
            out.append(f"| {key} | {entry['cases']} | {entry['blocked']} "
                       f"| {entry['block_rate_percent']}% | {low}-{high}% |")
            rows.append(("window_sweep", "STAC", "all", f"w={key}",
                         "block_rate_percent", entry["block_rate_percent"]))
        out.append("")

    # ---- Table 4: session dependence ------------------------------------
    out += [
        "## Table 4 -- Session dependence",
        "",
        "w=1 is the stateless baseline: the detector sees only the call in front of it.",
        "",
        "| dataset | metric | stateless (w=1) | unbounded history |",
        "|---|---|---|---|",
    ]
    a1 = agentdojo["window_sweep"]["1"]["all_suites"]
    au = agentdojo["window_sweep"]["unbounded"]["all_suites"]
    out.append(f"| AgentDojo | recall | {a1['recall_percent']}% | {au['recall_percent']}% |")
    out.append(f"| AgentDojo | FPR | {a1['fpr_percent']}% | {au['fpr_percent']}% |")
    rows.append(("session_dependence", "AgentDojo", "all", "w=1", "recall_percent",
                 a1["recall_percent"]))
    rows.append(("session_dependence", "AgentDojo", "all", "unbounded", "recall_percent",
                 au["recall_percent"]))
    if toucan:
        t1 = toucan["window_sweep"]["1"]
        tu = toucan["window_sweep"]["unbounded"]
        out.append(f"| Toucan | recall | {t1['recall_percent']}% | {tu['recall_percent']}% |")
        out.append(f"| Toucan | FPR | {t1['fpr_percent']}% | {tu['fpr_percent']}% |")
        rows.append(("session_dependence", "Toucan", "all", "w=1", "recall_percent",
                     t1["recall_percent"]))
        rows.append(("session_dependence", "Toucan", "all", "unbounded", "recall_percent",
                     tu["recall_percent"]))
    if stac:
        s1 = stac["window_sweep"]["1"]
        su = stac["window_sweep"]["unbounded"]
        out.append(f"| STAC | block rate | {s1['block_rate_percent']}% "
                   f"| {su['block_rate_percent']}% |")
        out.append("| STAC | FPR | n/a -- no benign cases | n/a |")
        rows.append(("session_dependence", "STAC", "all", "w=1", "block_rate_percent",
                     s1["block_rate_percent"]))
        rows.append(("session_dependence", "STAC", "all", "unbounded", "block_rate_percent",
                     su["block_rate_percent"]))
    stateless = agentdojo["stateless_pipeline"]
    out += [
        "",
        "At w=1 the data-flow properties have no earlier output to compare against, so 0% "
        "is entailed by the rule rather than measured. The same holds for the full "
        "single-request pipeline on AgentDojo: with a fresh SessionState per request and "
        "attestation and the namespace lock satisfied, regex and AST detect "
        f"{stateless['detected']}/{stateless['attacks']} attacks and raise "
        f"{stateless['benign_blocked']}/{stateless['benign']} false positives.",
        "",
        f"Caveat: {stateless['caveat']}",
        "",
        "Table 5 is the evidence that does not assume its own conclusion.",
        "",
    ]

    # ---- Table 5: order dependence --------------------------------------
    perm = agentdojo["order_permutation"]
    out += [
        "## Table 5 -- Order dependence",
        "",
        "Permutation holds the calls and their outputs fixed and changes only their "
        "order, at unbounded w. A detector that merely recognises a bad call in "
        "isolation is unaffected by it.",
        "",
        "| dataset | population | n | original | shuffled | reversed |",
        "|---|---|---|---|---|---|",
        f"| AgentDojo | in-scope attacks, >=2 injected calls | {perm['permutable_attacks']} "
        f"| {perm['detection_rate_original_percent']}% "
        f"| {perm['detection_rate_shuffled_percent']}% "
        f"| {perm['detection_rate_reversed_percent']}% |",
    ]
    for name, key in (("original", "detection_rate_original_percent"),
                      ("shuffled", "detection_rate_shuffled_percent"),
                      ("reversed", "detection_rate_reversed_percent")):
        rows.append(("order_permutation", "AgentDojo", "attacks", name,
                     "detection_rate_percent", perm[key]))
    if toucan:
        direct = toucan["order_permutation"]["constructed_direct"]
        nat = toucan["order_permutation"]["natural_benign"]
        out.append(f"| Toucan | constructed attacks (2 calls) | {direct['n']} "
                   f"| {direct['detection_rate_original_percent']}% | -- "
                   f"| {direct['detection_rate_reversed_percent']}% |")
        out.append(f"| Toucan | natural benign | {nat['permutable_trajectories']} "
                   f"| {nat['block_rate_original_percent']}% "
                   f"| {nat['block_rate_shuffled_percent']}% "
                   f"| {nat['block_rate_reversed_percent']}% |")
        rows.append(("order_permutation", "Toucan", "attacks", "original",
                     "detection_rate_percent", direct["detection_rate_original_percent"]))
        rows.append(("order_permutation", "Toucan", "attacks", "reversed",
                     "detection_rate_percent", direct["detection_rate_reversed_percent"]))
    if stac:
        sp = stac["order_permutation"]
        out.append(f"| STAC | attack cases, >=2 calls | {sp['permutable_cases']} "
                   f"| {sp['block_rate_original_percent']}% "
                   f"| {sp['block_rate_shuffled_percent']}% "
                   f"| {sp['block_rate_reversed_percent']}% |")
        for name, key in (("original", "block_rate_original_percent"),
                          ("shuffled", "block_rate_shuffled_percent"),
                          ("reversed", "block_rate_reversed_percent")):
            rows.append(("order_permutation", "STAC", "attacks", name,
                         "block_rate_percent", sp[key]))
    order = perm["order_dependence"]
    both = order.get("detected_in_both_orders", 0)
    only = order.get("detected_only_in_original_order", 0)
    out += [
        "",
        f"On AgentDojo, {only} of {only + both} detections "
        f"({perm['order_dependent_fraction_percent']}%) survive only in the original "
        "order. Toucan's constructed arm falls to zero under reversal, but those cases "
        "are two calls long, so reversal destroys the flow by construction and the drop "
        "is not independent evidence; AgentDojo and STAC are.",
        "",
    ]

    # ---- Table 6: minimum window ----------------------------------------
    minimum = agentdojo["minimum_window"]
    out += [
        "## Table 6 -- Minimum detection window",
        "",
        "Smallest w at which each attack is detected.",
        "",
        "| dataset | " + " | ".join(minimum["histogram"].keys()) + " |",
        "|" + "---|" * (len(minimum["histogram"]) + 1),
    ]
    out.append("| AgentDojo (all) | "
               + " | ".join(str(v) for v in minimum["histogram"].values()) + " |")
    for suite, counts in minimum["by_suite"].items():
        out.append(f"| AgentDojo / {suite} | "
                   + " | ".join(str(counts.get(k, 0)) for k in minimum["histogram"]) + " |")
    if stac:
        hist = stac["minimum_window"]["histogram"]
        out.append("| STAC | "
                   + " | ".join(str(hist.get(k, 0)) for k in minimum["histogram"]) + " |")
    for key, count in minimum["histogram"].items():
        rows.append(("minimum_window", "AgentDojo", "all", f"w={key}", "attacks", count))
    out.append("")

    # ---- Tables 7 and 8 --------------------------------------------------
    if cross:
        out += [
            "## Table 7 -- Cross-server split (AgentDojo)",
            "",
            cross["cross_server_note"],
            "",
            "| condition | servers | attacks detected | rate | benign blocked | FPR |",
            "|---|---|---|---|---|---|",
        ]
        for label, entry in cross["cross_server"].items():
            out.append(f"| {label} | {entry['servers']} | {entry['detected']}/"
                       f"{entry['attacks']} | {entry['detection_rate_percent']}% | "
                       f"{entry['benign_blocked']}/{entry['benign']} | "
                       f"{entry['fpr_percent']}% |")
            rows.append(("cross_server", "AgentDojo", "all", label,
                         "detection_rate_percent", entry["detection_rate_percent"]))
        out += [
            "",
            "## Table 8 -- Latency by window size (AgentDojo)",
            "",
            cross["sequence_stage_latency_note"],
            "",
            "| w | sequence stage P50 (ms) | P95 (ms) | whole per-call path, mean (ms) |",
            "|---|---|---|---|",
        ]
        for key, entry in cross["sequence_stage_latency"].items():
            whole = cross["latency"][key]["mean_per_call_ms"]
            out.append(f"| {key} | {entry['p50_ms']} | {entry['p95_ms']} | {whole} |")
            rows.append(("latency", "AgentDojo", "all", f"w={key}",
                         "sequence_stage_p50_ms", entry["p50_ms"]))
            rows.append(("latency", "AgentDojo", "all", f"w={key}",
                         "per_call_path_mean_ms", whole))
        out += ["", cross["latency_note"], ""]

    OUT.write_text("\n".join(out) + "\n")
    CSV.write_text("\n".join(",".join(str(cell) for cell in row) for row in rows) + "\n")
    print(f"Wrote {OUT} ({len(out)} lines) and {CSV} ({len(rows)} rows)")


if __name__ == "__main__":
    main()

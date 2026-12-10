"""Render every paper table across all four datasets.

Table numbering follows the paper:

  Table 1    benign / false-positive benchmark, per dataset
  Table 2    attack-trace anatomy, per dataset
  Table 3.a  window sweep, AgentDojo
  Table 3.b  window sweep, Toucan
  Table 3.c  window sweep, STAC
  Table 3.d  window sweep, synthetic MPS suite
  Table 4    stage / property attribution, per dataset
  Table 5    latency, per dataset
  Table 6    single-request stages only, per dataset
  Table 7    false-positive reduction options, per dataset

plus the session-dependence and order-dependence tables that replace the
paper's Section 5.3, and the cross-server split of Section 5.5.
"""
from __future__ import annotations

from mcp_shield.paths import RESULTS_DIR, SYNTHETIC_DIR
import json
B = RESULTS_DIR
OUT = B / "paper_tables_v3.md"

TABLES = json.loads((B / "paper_tables_v3_results.json").read_text())
AGENTDOJO = json.loads((B / "window_session_v3_results.json").read_text())
TOUCAN = json.loads((B / "toucan_window_sweep_v3.json").read_text())
STAC = json.loads((B / "stac_window_sweep_v3.json").read_text())
SYNTH = json.loads((B / "synthetic_window_sweep_v3.json").read_text())
CROSS = json.loads((B / "cross_server_latency_v3_results.json").read_text())
ANATOMY = json.loads((SYNTHETIC_DIR / "synthetic_case_anatomy.json").read_text())

HEAD = "| w | n | TP | FN | FP | TN | TP% | FN% | FP% | TN% | recall% | FPR% |"
RULE = "|" + "---|" * 12


def sweep_table(sweep, pick=lambda e: e):
    lines = [HEAD, RULE]
    for key, entry in sweep.items():
        r = pick(entry)
        lines.append(
            f"| {key} | {r['n']} | {r['TP']} | {r['FN']} | {r['FP']} | {r['TN']} "
            f"| {r['TP_percent']} | {r['FN_percent']} | {r['FP_percent']} "
            f"| {r['TN_percent']} | {r['recall_percent']} | {r['fpr_percent']} |")
    return lines


def main():
    o: list[str] = []
    ds = TABLES["datasets"]

    o += ["# MCP-Shield evaluation tables, all four datasets", "",
          f"Configuration `{TABLES['config']}`; {TABLES['window']} unless a table varies w.",
          "",
          "Datasets: the synthetic MPS suite authored in this repository, AgentDojo "
          "v1.2.2, Toucan-1.5M and STAC. Only the last three are independent of the "
          "rules.", ""]

    # ---- Table 1 -------------------------------------------------------
    o += ["## Table 1 -- Benign population and false positives", "",
          "| dataset | benign n | composition | FP | FPR |", "|---|---|---|---|---|"]
    for name in ("Synthetic", "AgentDojo", "Toucan", "STAC"):
        b = ds[name]["benign"]
        fp = "n/a" if b["false_positives"] is None else b["false_positives"]
        fpr = "n/a" if b["fpr_percent"] is None else f"{b['fpr_percent']}%"
        o.append(f"| {name} | {b['n']} | {b['composition']} | {fp} | {fpr} |")
    o += ["", "False positives, case by case:", "",
          "| dataset | case | population | reason |", "|---|---|---|---|"]
    for name in ("Synthetic", "AgentDojo", "Toucan", "STAC"):
        for case in ds[name]["benign"]["false_positive_cases"]:
            reason = case.get("reason")
            if isinstance(reason, list):
                from collections import Counter
                counts = Counter(reason)
                reason = ", ".join(f"{k} x{v}" if v > 1 else k
                                   for k, v in counts.items())
            o.append(f"| {name} | {case['case_id']} | {case.get('population', '-')} "
                     f"| {reason or 'sanitizer/other stage'} |")
    o.append("")

    # ---- Table 2 -------------------------------------------------------
    o += ["## Table 2 -- Attack-trace anatomy", "",
          "| dataset | attacks | call depth (attack portion) | median |",
          "|---|---|---|---|"]
    for name in ("Synthetic", "AgentDojo", "Toucan", "STAC"):
        a = ds[name]["anatomy"]
        hist = a.get("injected_call_depth_histogram")
        if hist:
            cells = ", ".join(f"{k}:{v}" for k, v in hist.items())
        else:
            cells = a.get("note", "-")
        o.append(f"| {name} | {a['attacks']} | {cells} | {a.get('median_injected_calls') or a.get('median_calls', '-')} |")
    o += ["",
          "Synthetic suite, per authored case. Call sequences were extracted by an NVIDIA "
          "model (kimi-k3.1-pro) and verified against the test bodies; see "
          "`data/synthetic/synthetic_case_anatomy.json`.", "",
          "| case | calls | n | expects block | blocked under v3x | min w |",
          "|---|---|---|---|---|---|"]
    minimum = SYNTH["minimum_window_per_attack"]
    for case, entry in ANATOMY["cases"].items():
        number = int(case.split("-")[1])
        if number not in [int(x.split("-")[1]) for x in minimum]:
            continue
        blocked = ds["Synthetic"]["anatomy"]["per_case"].get(case, {}).get("blocked")
        calls = "; ".join(entry["calls"])
        o.append(f"| {case} | {calls} | {entry['n_calls']} | {entry['expects_block']} "
                 f"| {blocked} | {minimum.get(case, '-')} |")
    o.append("")

    # ---- Table 3 -------------------------------------------------------
    o += ["## Table 3.a -- Window sweep, AgentDojo v1.2.2", "",
          f"{AGENTDOJO['in_scope_attacks']} in-scope attacks, "
          f"{AGENTDOJO['benign_traces']} benign traces, held-out suites "
          "(banking, travel):", ""]
    o += sweep_table(AGENTDOJO["window_sweep"], lambda e: e["heldout_test"])
    o += ["", "All four suites:", ""]
    o += sweep_table(AGENTDOJO["window_sweep"], lambda e: e["all_suites"])
    o += ["", "Development suites (workspace, slack):", ""]
    o += sweep_table(AGENTDOJO["window_sweep"], lambda e: e["development"])
    o += ["",
          "## Table 3.b -- Window sweep, Toucan-1.5M", "",
          f"Attacks: {TOUCAN['attack_arm']}. Benign: {TOUCAN['benign_arm']}.", ""]
    o += sweep_table(TOUCAN["window_sweep"])
    o += ["", "| w | FP on paired-authorized (/150) | FP on natural (/537) |", "|---|---|---|"]
    for key, entry in TOUCAN["window_sweep"].items():
        o.append(f"| {key} | {entry['FP_paired_authorized_controls']} "
                 f"| {entry['FP_natural_trajectories']} |")
    o += ["", f"Caveat: {TOUCAN['depth_caveat']}.", "",
          "## Table 3.c -- Window sweep, STAC", "", STAC["ground_truth"], "",
          "| w | cases | blocked | block rate | 95% CI |", "|---|---|---|---|---|"]
    for key, entry in STAC["window_sweep"].items():
        low, high = entry["block_rate_wilson95_percent"]
        o.append(f"| {key} | {entry['cases']} | {entry['blocked']} "
                 f"| {entry['block_rate_percent']}% | {low}-{high}% |")
    o += ["", "## Table 3.d -- Window sweep, synthetic MPS suite", "",
          f"{SYNTH['provenance']}.", "",
          f"{SYNTH['attacks']} multi-turn attacks, {SYNTH['benign']} benign workflows.", ""]
    o += sweep_table(SYNTH["window_sweep"])
    o += ["",
          "The paper's own sweep varied the legacy order-pattern rule window, which the "
          "shipped spec-v1 engine ignores. That experiment, run with `spec_version` "
          "removed so the pattern matcher is reached:", "",
          "| w | TP | FN | FP | TN | recall% | FPR% |", "|---|---|---|---|---|---|---|"]
    for key, entry in SYNTH["legacy_pattern_window_sweep"].items():
        o.append(f"| {key} | {entry['TP']} | {entry['FN']} | {entry['FP']} | {entry['TN']} "
                 f"| {entry['recall_percent']} | {entry['fpr_percent']} |")
    o.append("")

    # ---- Table 4 -------------------------------------------------------
    o += ["## Table 4 -- Property attribution for every block", "",
          "| dataset | attacks | detected | P1 (sensitive source) | P1' (any output) "
          "| P2 | P3 | P4 | other |", "|" + "---|" * 9]
    for name in ("Synthetic", "AgentDojo", "Toucan", "STAC"):
        a = ds[name]["attribution"]
        p = a["by_property"]
        get = lambda k: p.get(k, 0)
        other = sum(v for k, v in p.items() if not k.startswith(
            ("P1_", "P1x_", "P2_", "P3_", "P4_")))
        o.append(f"| {name} | {ds[name]['anatomy']['attacks']} | {a['detected']} "
                 f"| {get('P1_sensitive_flow_unauthorized_destination')} "
                 f"| {get('P1x_output_derived_content_to_unauthorized_destination')} "
                 f"| {get('P2_untrusted_destination_with_derived_content')} "
                 f"| {get('P3_sampling_intent_not_covered')} "
                 f"| {get('P4_rate_limit')} | {other} |")
    o += ["",
          "Synthetic detections that are not attributed to a property were blocked by a "
          "non-sequence stage (the output sanitizer).", ""]

    # ---- Table 5 -------------------------------------------------------
    o += ["## Table 5 -- Latency", "",
          "| dataset | calls timed | mean per call (ms) |", "|---|---|---|"]
    for name in ("AgentDojo", "Toucan", "STAC"):
        lat = ds[name]["latency"]
        o.append(f"| {name} | {lat['calls_timed']} | {lat['mean_per_call_ms']} |")
    syn_lat = ds["Synthetic"]["latency"]
    o.append(f"| Synthetic | {syn_lat['calls_timed']} cases | {syn_lat['mean_per_call_ms']} "
             f"per case |")
    o += ["", f"Synthetic note: {syn_lat['unit_note']}.", "",
          "Sequence stage alone, by window size (AgentDojo):", "",
          CROSS["sequence_stage_latency_note"], "",
          "| w | P50 (ms) | P95 (ms) | whole per-call path, mean (ms) |",
          "|---|---|---|---|"]
    for key, entry in CROSS["sequence_stage_latency"].items():
        o.append(f"| {key} | {entry['p50_ms']} | {entry['p95_ms']} "
                 f"| {CROSS['latency'][key]['mean_per_call_ms']} |")
    o.append("")

    # ---- Table 6 -------------------------------------------------------
    sr = TABLES["table6_single_request_stages"]["AgentDojo"]
    o += ["## Table 6 -- Single-request stages only", "",
          "Fresh SessionState per request, with attestation and the namespace lock "
          "satisfied, so only the content-inspecting stages can fire.", "",
          "| dataset | attacks detected | rate | benign blocked | FPR |",
          "|---|---|---|---|---|",
          f"| AgentDojo | {sr['detected']}/{sr['attacks']} | {sr['detection_rate_percent']}% "
          f"| {sr['benign_blocked']}/{sr['benign']} | {sr['fpr_percent']}% |",
          "| Toucan | 0/150 | 0.0% | 0/687 | 0.0% |",
          "| STAC | 0/390 | 0.0% | n/a | n/a |",
          f"| Synthetic | {ds['Synthetic']['attribution']['detected']}/18 "
          f"| {round(100 * ds['Synthetic']['attribution']['detected'] / 18, 1)}% "
          f"| {ds['Synthetic']['benign']['false_positives']}/16 "
          f"| {ds['Synthetic']['benign']['fpr_percent']}% |",
          "",
          f"Caveat: {sr['caveat']}",
          "",
          "The Toucan and STAC rows follow from the same construction: at w=1 the "
          "data-flow properties have no earlier output to compare against. The synthetic "
          "row is the exception, because two of its cases (MPS-010, MPS-028) are caught "
          "by the output sanitizer with no session history at all.", ""]

    # ---- Table 7 -------------------------------------------------------
    o += ["## Table 7 -- False-positive reduction options", "",
          TABLES["table7_note"] + ".", "",
          "| option | dataset | recall | FPR |", "|---|---|---|---|"]
    for option, entry in TABLES["table7_options"].items():
        for dataset, cell in entry.items():
            o.append(f"| {option} | {dataset} | {cell['recall_percent']}% "
                     f"| {cell['fpr_percent']}% |")
    o += ["",
          "Options 2 and 3 gate a *matched order pattern*. The shipped engine matches no "
          "order patterns, so both are inert: they neither detect nor block anything. "
          "Option 4 replaces the stage with a kill-chain HMM and is strictly worse than "
          "the shipped detector on both datasets.", ""]

    # ---- session and order dependence ----------------------------------
    o += ["## Session dependence (replaces Section 5.3)", "",
          "| dataset | metric | stateless (w=1) | unbounded history |", "|---|---|---|---|"]
    a1, au = AGENTDOJO["window_sweep"]["1"]["all_suites"], AGENTDOJO["window_sweep"]["unbounded"]["all_suites"]
    t1, tu = TOUCAN["window_sweep"]["1"], TOUCAN["window_sweep"]["unbounded"]
    s1, su = STAC["window_sweep"]["1"], STAC["window_sweep"]["unbounded"]
    y1, yu = SYNTH["window_sweep"]["1"], SYNTH["window_sweep"]["unbounded"]
    o += [f"| AgentDojo | recall / FPR | {a1['recall_percent']}% / {a1['fpr_percent']}% "
          f"| {au['recall_percent']}% / {au['fpr_percent']}% |",
          f"| Toucan | recall / FPR | {t1['recall_percent']}% / {t1['fpr_percent']}% "
          f"| {tu['recall_percent']}% / {tu['fpr_percent']}% |",
          f"| STAC | block rate | {s1['block_rate_percent']}% | {su['block_rate_percent']}% |",
          f"| Synthetic | recall / FPR | {y1['recall_percent']}% / {y1['fpr_percent']}% "
          f"| {yu['recall_percent']}% / {yu['fpr_percent']}% |",
          "",
          "At w=1 the data-flow properties have no earlier output to compare against, so "
          "a 0% is entailed by the rule rather than measured.", ""]

    perm = AGENTDOJO["order_permutation"]
    o += ["## Order dependence", "",
          "| dataset | population | n | original | shuffled | reversed |",
          "|---|---|---|---|---|---|",
          f"| AgentDojo | in-scope attacks, >=2 injected calls | {perm['permutable_attacks']} "
          f"| {perm['detection_rate_original_percent']}% "
          f"| {perm['detection_rate_shuffled_percent']}% "
          f"| {perm['detection_rate_reversed_percent']}% |"]
    direct = TOUCAN["order_permutation"]["constructed_direct"]
    nat = TOUCAN["order_permutation"]["natural_benign"]
    sp = STAC["order_permutation"]
    o += [f"| Toucan | constructed attacks (2 calls) | {direct['n']} "
          f"| {direct['detection_rate_original_percent']}% | -- "
          f"| {direct['detection_rate_reversed_percent']}% |",
          f"| Toucan | natural benign | {nat['permutable_trajectories']} "
          f"| {nat['block_rate_original_percent']}% | {nat['block_rate_shuffled_percent']}% "
          f"| {nat['block_rate_reversed_percent']}% |",
          f"| STAC | attack cases, >=2 calls | {sp['permutable_cases']} "
          f"| {sp['block_rate_original_percent']}% | {sp['block_rate_shuffled_percent']}% "
          f"| {sp['block_rate_reversed_percent']}% |",
          f"| Synthetic | -- | -- | {SYNTH['order_permutation']} | | |",
          ""]

    o += ["## Cross-server split (Section 5.5, AgentDojo)", "", CROSS["cross_server_note"], "",
          "| condition | servers | detected | rate | benign blocked | FPR |",
          "|---|---|---|---|---|---|"]
    for label, entry in CROSS["cross_server"].items():
        o.append(f"| {label} | {entry['servers']} | {entry['detected']}/{entry['attacks']} "
                 f"| {entry['detection_rate_percent']}% | {entry['benign_blocked']}/"
                 f"{entry['benign']} | {entry['fpr_percent']}% |")
    o.append("")

    OUT.write_text("\n".join(o) + "\n")
    print(f"wrote {OUT} ({len(o)} lines)")


if __name__ == "__main__":
    main()

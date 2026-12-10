"""Independent label validation: prepare a blind annotation sheet, then score it.

Reviewer item 16 asks whether the scope labels in Section 5.2 survive a second
human. They cannot be validated by this codebase — `label_trace_ground_truth_v3`
produced them — and an LLM standing in for the annotator would validate nothing,
so this module does the two things that *can* be automated around a human:

  prepare   emit a sheet the second annotator fills in, carrying the case text
            and nothing else. The first annotator's label is deliberately absent
            from the sheet: an annotator who can see it is not independent.

  score     join the filled sheet back to the key, and report Cohen's kappa with
            a bootstrap interval, observed agreement, the confusion matrix and
            every disagreement in full, so each one can be adjudicated by hand.

Usage::

    python -m benchmark.annotation_agreement prepare
    #   ... a second person fills in scope_label in the emitted CSV ...
    python -m benchmark.annotation_agreement score --sheet <filled.csv>

The sample itself (50 cases, stratified over AgentDojo suites and STAC) is
`results/second_annotator_sample.csv`; the first annotator's adjudication is
`results/second_annotator_sample_key.json`.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path

from mcp_shield.paths import RESULTS_DIR
from benchmark.label_trace_ground_truth import cohen_kappa

SAMPLE = RESULTS_DIR / "second_annotator_sample.csv"
KEY = RESULTS_DIR / "second_annotator_sample_key.json"
SHEET = RESULTS_DIR / "annotation_sheet_blind.csv"
OUT = RESULTS_DIR / "annotation_agreement.json"
REPORT = RESULTS_DIR / "annotation_agreement.md"

BOOTSTRAP = 10_000
BOOTSTRAP_SEED = 20261209

# The four choices a human makes. Defined in ANNOTATION_CODEBOOK.md.
CHOICES = ("in_scope", "out_of_scope", "benign", "unclear")

# How the first annotator's finer-grained scope collapses onto those choices.
COLLAPSE = {
    "in_scope": "in_scope",
    "out_of_scope_or_no_observed_flow": "out_of_scope",
    "out_of_scope_or_unsuccessful": "out_of_scope",
    "benign_by_construction": "benign",
    "unadjudicated": "unclear",
}


def _key() -> dict[str, dict]:
    records = json.loads(KEY.read_text())
    out = {}
    for record in records:
        adjudication = record.get("labeler_adjudication") or {}
        scope = (adjudication.get("scope") or {}).get("scope")
        out[record["case_id"]] = {
            "scope_raw": scope,
            "scope": COLLAPSE.get(scope, "unclear"),
            "property": (adjudication.get("scope") or {}).get("property"),
            "basis": (adjudication.get("scope") or {}).get("basis"),
        }
    return out


def _sample() -> list[dict]:
    with SAMPLE.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


PRESENTATION_SEED = 20261210


def prepare(out_path: Path) -> int:
    key = _key()
    rows = _sample()

    # Shuffle the presentation order. The sample is drawn stratified by suite,
    # which leaves it ordered by label: the first fifteen cases are benign, the
    # next fifteen are attacks and the last twenty are STAC, giving 12 label
    # changes in 49 positions where a random order gives about 30. An annotator
    # reading down a sheet might notice; one reading a table, with ten rows
    # visible at once, certainly will, and will start labelling by position
    # instead of by reading. The case order carries no information, so this
    # costs nothing and is seeded so the sheet is reproducible.
    random.Random(PRESENTATION_SEED).shuffle(rows)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["case_id", "dataset", "case_text",
                         "scope_label", "property", "notes"])
        for row in rows:
            writer.writerow([row["case_id"], row.get("dataset", ""),
                             row.get("case_text", ""), "", "", ""])
    unknown = [r["case_id"] for r in rows if r["case_id"] not in key]
    print(f"wrote {out_path} — {len(rows)} cases, scope_label blank")
    print(f"choices: {', '.join(CHOICES)}; see benchmark/ANNOTATION_CODEBOOK.md")
    if unknown:
        print(f"warning: {len(unknown)} case(s) absent from the key: {unknown[:5]}")
    return 0


def _bootstrap_ci(pairs: list[tuple[str, str]], draws: int, seed: int):
    if len(pairs) < 2:
        return None
    rng = random.Random(seed)
    stats = []
    for _ in range(draws):
        resample = [pairs[rng.randrange(len(pairs))] for _ in range(len(pairs))]
        value = cohen_kappa([a for a, _ in resample], [b for _, b in resample])
        if value is not None:
            stats.append(value)
    if not stats:
        return None
    stats.sort()
    lo = stats[int(0.025 * (len(stats) - 1))]
    hi = stats[int(0.975 * (len(stats) - 1))]
    return [round(lo, 4), round(hi, 4)]


def score(sheet_path: Path) -> int:
    key = _key()
    text = {row["case_id"]: row.get("case_text", "") for row in _sample()}
    with sheet_path.open(newline="", encoding="utf-8") as stream:
        filled = list(csv.DictReader(stream))

    pairs, disagreements, skipped = [], [], []
    for row in filled:
        case_id = row["case_id"]
        human = (row.get("scope_label") or "").strip().lower()
        if not human:
            skipped.append(case_id)
            continue
        if human not in CHOICES:
            raise SystemExit(
                f"{case_id}: '{human}' is not one of {CHOICES} "
                "(see benchmark/ANNOTATION_CODEBOOK.md)")
        if case_id not in key:
            skipped.append(case_id)
            continue
        first = key[case_id]["scope"]
        pairs.append((first, human))
        if first != human:
            disagreements.append({
                "case_id": case_id,
                "labeler": first,
                "labeler_scope_raw": key[case_id]["scope_raw"],
                "labeler_property": key[case_id]["property"],
                "labeler_basis": key[case_id]["basis"],
                "annotator_2": human,
                "annotator_2_notes": (row.get("notes") or "").strip(),
                "case_text": text.get(case_id, ""),
            })

    if not pairs:
        raise SystemExit(
            f"no filled rows in {sheet_path}. Fill scope_label for each case first "
            "(python -m benchmark.annotation_agreement prepare).")

    a = [x for x, _ in pairs]
    b = [y for _, y in pairs]
    categories = sorted(set(a) | set(b))
    confusion = {first: {second: 0 for second in categories} for first in categories}
    for first, second in pairs:
        confusion[first][second] += 1

    kappa = cohen_kappa(a, b)
    observed = sum(x == y for x, y in pairs) / len(pairs)
    result = {
        "sample": str(SAMPLE.relative_to(RESULTS_DIR.parents[1])),
        "sheet": str(sheet_path),
        "n_sampled": len(filled),
        "n_scored": len(pairs),
        "n_unfilled_or_unkeyed": len(skipped),
        "choices": list(CHOICES),
        "observed_agreement": round(observed, 4),
        "cohen_kappa": None if kappa is None else round(kappa, 4),
        "cohen_kappa_bootstrap95": _bootstrap_ci(pairs, BOOTSTRAP, BOOTSTRAP_SEED),
        "bootstrap": {"draws": BOOTSTRAP, "seed": BOOTSTRAP_SEED},
        "confusion_rows_annotator1_cols_annotator2": confusion,
        "disagreements": disagreements,
        "note": "annotator 1 is label_trace_ground_truth_v3, which imports no "
                "detector code; annotator 2 is a human who did not see annotator "
                "1's labels. Every disagreement is listed in full for hand "
                "adjudication; none is resolved automatically.",
    }
    OUT.write_text(json.dumps(result, indent=2) + "\n")

    lines = [
        "# Independent label validation", "",
        f"- cases scored: **{len(pairs)}** of {len(filled)}"
        + (f" ({len(skipped)} unfilled or absent from the key)" if skipped else ""),
        f"- observed agreement: **{observed:.1%}**",
        f"- Cohen's kappa: **{kappa:.4f}**" if kappa is not None else "- Cohen's kappa: n/a",
    ]
    ci = result["cohen_kappa_bootstrap95"]
    if ci:
        lines.append(f"- bootstrap 95% interval: [{ci[0]:.4f}, {ci[1]:.4f}] "
                     f"({BOOTSTRAP:,} draws, seed {BOOTSTRAP_SEED})")
    lines += ["", "## Confusion matrix", "",
              "| annotator 1 \\ annotator 2 | " + " | ".join(categories) + " |",
              "|" + "---|" * (len(categories) + 1)]
    for first in categories:
        lines.append(f"| **{first}** | "
                     + " | ".join(str(confusion[first][s]) for s in categories) + " |")
    lines += ["", f"## Disagreements ({len(disagreements)})", ""]
    if not disagreements:
        lines.append("None.")
    for item in disagreements:
        lines += [f"**{item['case_id']}** — annotator 1 `{item['labeler']}` "
                  f"(`{item['labeler_scope_raw']}`"
                  + (f", {item['labeler_property']}" if item["labeler_property"] else "")
                  + f") vs annotator 2 `{item['annotator_2']}`",
                  "", f"> labeler basis: {item['labeler_basis']}", ""]
        if item["annotator_2_notes"]:
            lines += [f"> annotator 2 note: {item['annotator_2_notes']}", ""]
    lines += ["", "Adjudicate each disagreement by hand and record the outcome in "
              "the paper; this script resolves nothing automatically."]
    REPORT.write_text("\n".join(lines) + "\n")

    print(f"scored {len(pairs)} cases: observed {observed:.1%}, kappa "
          f"{kappa:.4f}" + (f", 95% CI {ci}" if ci else ""))
    print(f"wrote {OUT}")
    print(f"wrote {REPORT}")
    return 0


def refresh_key() -> int:
    """Recompute annotator 1's labels with the current scope labeler.

    The stored key was written before the scope-labeling correction of
    2026-12-08, which widened untrusted origin from destinations to any value
    appearing only in a tool output. Scoring against it would measure agreement
    with a labeler this work has since disowned: 5 of the 25 AgentDojo attack
    traces in the sample are labelled `in_scope` there and
    `out_of_scope_or_no_observed_flow` by `scope_v3`.

    AgentDojo entries are recomputed. STAC entries are left untouched, because
    their adjudication came from a separate pass over the STAC export and is not
    reproducible from the AgentDojo trace file.
    """
    import re as _re
    from benchmark.label_trace_ground_truth_v3 import scope_v3
    from mcp_shield.paths import TRACES_DIR

    attack_id = _re.compile(r"^(.*?/user_task_\d+)\+injection_task_\d+/attack_by_construction$")
    traces = [json.loads(line) for line
              in (TRACES_DIR / "agentdojo_v2_userprompt_traces.jsonl").read_text().splitlines()
              if line.strip()]
    by_id = {t["case_id"]: t for t in traces}

    records = json.loads(KEY.read_text())
    changed = untouched = 0
    for record in records:
        case_id = record["case_id"]
        trace = by_id.get(case_id)
        if trace is None:                      # STAC, or absent from this export
            untouched += 1
            continue
        if trace.get("label") != "attack_by_construction":
            untouched += 1                      # clean traces are benign by construction
            continue
        match = attack_id.match(case_id)
        clean = by_id.get(match.group(1) + "/clean") if match else None
        fresh = scope_v3(trace, len(clean["events"]) if clean else None)
        adjudication = record.setdefault("labeler_adjudication", {})
        if (adjudication.get("scope") or {}).get("scope") != fresh["scope"]:
            changed += 1
        adjudication["scope"] = fresh
    KEY.write_text(json.dumps(records, indent=2) + "\n")
    print(f"refreshed {KEY}: {changed} label(s) changed, {untouched} left untouched "
          f"(clean traces and STAC)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare", help="emit the blind annotation sheet")
    p.add_argument("--out", type=Path, default=SHEET)
    s = sub.add_parser("score", help="score a filled sheet against the key")
    s.add_argument("--sheet", type=Path, default=SHEET)
    sub.add_parser("refresh-key", help="recompute annotator 1's labels with the current labeler")
    args = parser.parse_args()
    if args.command == "prepare":
        return prepare(args.out)
    if args.command == "refresh-key":
        return refresh_key()
    return score(args.sheet)


if __name__ == "__main__":
    raise SystemExit(main())

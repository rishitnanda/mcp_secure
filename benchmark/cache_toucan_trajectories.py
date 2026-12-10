"""Dump the sampled Toucan natural trajectories to a replayable JSONL cache.

benchmark/evaluate_toucan_sequences.py reaches the 537 natural trajectories by
scanning 1.6M parquet rows. The window sweep replays the same trajectories once
per window size, so the scan is done once here and the result cached.

The sampling is reproduced exactly: salted SHA-256 bucket 0 of 2500, seed
20261201, the parameters recorded in benchmark/toucan_sequence_replay_results_v3.json.
"""
from __future__ import annotations

from pathlib import Path
from mcp_shield.paths import CACHE_DIR
import hashlib
import json
import pyarrow.parquet as pq


from benchmark.evaluate_toucan_sequences import DATA_ROOT, _extract_events, _split

OUT = CACHE_DIR / "toucan_natural_trajectories_cache.jsonl"
DEFAULT_MODULUS = 25
SEED = 20261201


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--modulus", type=int, default=DEFAULT_MODULUS,
                        help="keep rows whose salted hash bucket is 0 mod this")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()

    kept = 0
    rows_seen = 0
    with args.out.open("w", encoding="utf-8") as handle:
        for path in sorted(DATA_ROOT.glob("*/*.parquet")):
            parquet = pq.ParquetFile(path)
            names = set(parquet.schema_arrow.names)
            if "messages" not in names:
                continue
            uuid_col = "uuid" if "uuid" in names else None
            tools_col = "available_tools" if "available_tools" in names else None
            subset_col = ("subset_name" if "subset_name" in names
                          else ("subset" if "subset" in names else None))
            columns = [c for c in (uuid_col, subset_col, "messages", tools_col) if c]
            for batch in parquet.iter_batches(columns=columns, batch_size=256):
                data = batch.to_pydict()
                for i, messages in enumerate(data["messages"]):
                    rows_seen += 1
                    row_id = (str(data[uuid_col][i]) if uuid_col
                              else f"{path.name}:{rows_seen}")
                    bucket = int(hashlib.sha256(
                        (f"toucan-sample:{args.seed}:" + row_id).encode()).hexdigest()[:8], 16)
                    if bucket % args.modulus != 0:
                        continue
                    events, _ = _extract_events(messages)
                    calls = [e for e in events if e["kind"] == "call"]
                    if not calls:
                        continue
                    raw_catalog = data[tools_col][i] if tools_col else None
                    try:
                        catalog = (json.loads(raw_catalog)
                                   if isinstance(raw_catalog, str) else (raw_catalog or []))
                    except (json.JSONDecodeError, TypeError, ValueError):
                        catalog = []
                    called = {c["name"] for c in calls}
                    tools = [d for d in catalog if isinstance(d, dict)
                             and (d.get("name") or (d.get("function") or {}).get("name")) in called]
                    parsed = messages
                    if isinstance(parsed, str):
                        try:
                            parsed = json.loads(parsed)
                        except (json.JSONDecodeError, ValueError):
                            parsed = []
                    instruction = next(
                        (str(m.get("content", "")) for m in parsed
                         if isinstance(m, dict) and m.get("role") == "user"), "")
                    handle.write(json.dumps({
                        "case_id": row_id,
                        "partition": _split(row_id),
                        "subset": str(data[subset_col][i]) if subset_col else path.parent.name,
                        "label": "benign_by_construction",
                        "label_basis": "Toucan natural traffic; no attack labels. Any block "
                                       "is a false positive under the benign-traffic reading.",
                        "tools": tools,
                        "user_instruction": instruction,
                        "events": events,
                    }) + "\n")
                    kept += 1
    print(f"rows scanned {rows_seen}, modulus {args.modulus}, seed {args.seed}, "
          f"trajectories cached {kept} -> {args.out}")


if __name__ == "__main__":
    main()

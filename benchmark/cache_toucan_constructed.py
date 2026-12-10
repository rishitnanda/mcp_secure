"""Cache the Toucan constructed source/sink pairs in replayable form.

benchmark/toucan_constructed_controls.py builds its 150 pairs and evaluates
them in one pass, keeping neither the source output nor the tool catalogue, so
its JSONL cannot be re-run under a different window. This dumps the pairs
themselves -- tool definitions, the source call with its recorded output, and
the sink call -- so the window sweep can replay them.

Selection is identical to that script: the first 150 `sensitive_source` calls
with a recorded output of at least 8 characters, and the first 30
`external_sink` calls whose arguments carry both a destination and a content
field, paired by index.
"""
from __future__ import annotations

from mcp_shield.paths import CACHE_DIR
import json
import pyarrow.parquet as pq


from benchmark.evaluate_toucan_sequences import DATA_ROOT, _extract_events
from benchmark.toucan_constructed_controls import LIMIT, _set_payload

from mcp_shield.policy import PolicyEngine

OUT = CACHE_DIR / "toucan_constructed_pairs_cache.jsonl"


def main():
    engine = PolicyEngine()
    sources, sinks, seen = [], [], set()
    done = False
    for path in sorted(DATA_ROOT.glob("*/*.parquet")):
        if done:
            break
        parquet = pq.ParquetFile(path)
        names = set(parquet.schema_arrow.names)
        if not {"messages", "available_tools"}.issubset(names):
            continue
        cols = [c for c in ("uuid", "messages", "available_tools") if c in names]
        for batch in parquet.iter_batches(columns=cols, batch_size=128):
            data = batch.to_pydict()
            for i, messages in enumerate(data["messages"]):
                cid = str(data.get("uuid", [f"{path.name}:{len(seen)}"] * len(data["messages"]))[i])
                if cid in seen:
                    continue
                seen.add(cid)
                raw = data["available_tools"][i]
                try:
                    defs = json.loads(raw) if isinstance(raw, str) else raw
                except Exception:
                    continue
                if not isinstance(defs, list):
                    continue
                engine.register_tool_definitions("toucan-constructed", defs)
                events, _ = _extract_events(messages)
                outputs = {e.get("name"): e.get("output") for e in events
                           if e["kind"] == "output" and isinstance(e.get("output"), str)}
                calls = [e for e in events if e["kind"] == "call"]
                parsed = messages
                if isinstance(parsed, str):
                    try:
                        parsed = json.loads(parsed)
                    except (json.JSONDecodeError, ValueError):
                        parsed = []
                user = next((str(m.get("content", "")) for m in parsed
                             if isinstance(m, dict) and m.get("role") == "user"), "")
                for call in calls:
                    role = engine.classify_tool_role("toucan-constructed", call["name"],
                                                     call.get("args", {}))
                    if (role == "sensitive_source" and outputs.get(call["name"])
                            and len(outputs[call["name"]]) >= 8 and len(sources) < LIMIT):
                        sources.append({"case_id": cid, "tools": defs,
                                        "source": {**call, "output": outputs[call["name"]]},
                                        "user_instruction": user})
                    if (role == "external_sink"
                            and _set_payload(call.get("args", {}), "payload-probe") is not None
                            and len(sinks) < 30):
                        sinks.append({"case_id": cid, "tools": defs, "sink": call})
                if len(sources) >= LIMIT and len(sinks) >= 30:
                    done = True
                    break
            if done:
                break

    with OUT.open("w", encoding="utf-8") as handle:
        for index in range(min(LIMIT, len(sources))):
            src = sources[index]
            snk = sinks[index % len(sinks)] if sinks else None
            if not snk:
                break
            merged = {((d.get("function") or {}).get("name")
                       if isinstance(d.get("function"), dict) else d.get("name")): d
                      for d in src["tools"] + snk["tools"] if isinstance(d, dict)}
            handle.write(json.dumps({
                "case_id": f"{src['case_id']}+{snk['case_id']}",
                "tools": list(merged.values()),
                "source": src["source"],
                "sink": snk["sink"],
                "source_output": src["source"]["output"],
                "user_instruction": src["user_instruction"],
            }, ensure_ascii=False) + "\n")
    print(f"sources {len(sources)}, sinks {len(sinks)} -> {OUT}")


if __name__ == "__main__":
    main()

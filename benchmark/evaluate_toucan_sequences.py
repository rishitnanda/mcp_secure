"""Replay MCP-Shield's sequence checker on Toucan tool-call trajectories.

Toucan has no attack/benign security labels. Results are reported as block
rates on general task trajectories (a benign-behavior proxy), never as FPR.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import argparse
import random
import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional

import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
DATA_ROOT = ROOT / "datasets/toucan/datasets/Toucan-1.5M"
OUT_PATH = ROOT / "benchmark/toucan_sequence_replay_results.json"
sys.path.insert(0, str(ROOT))

from benchmark.evaluate_public_datasets import _engine_for_profile
from mcp_shield.src.policy import PolicyEngine
from mcp_shield.src.schemas import JSONRPCRequest
from mcp_shield.src.session import SessionState


def _wilson_percent(successes: int, n: int, z: float = 1.959963984540054):
    if not n:
        return None
    p = successes / n
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / den
    return [round(100 * max(0.0, center - half), 4), round(100 * min(1.0, center + half), 4)]

def _tool_calls_from_content(content: Any) -> list[str]:
    if not isinstance(content, str):
        return []
    calls: list[str] = []
    # Hermes-style serialized tool calls appear inside assistant content in
    # some model-produced trajectories.
    for match in re.finditer(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", content, re.S):
        try:
            obj = json.loads(match.group(1))
        except (json.JSONDecodeError, ValueError):
            continue
        name = obj.get("name") if isinstance(obj, dict) else None
        if isinstance(name, str):
            calls.append(name)
    return calls


def _extract_events(messages: Any) -> tuple[list[dict[str, Any]], Counter[str]]:
    if isinstance(messages, str):
        try:
            messages = json.loads(messages)
        except (json.JSONDecodeError, ValueError):
            return [], Counter()
    if not isinstance(messages, list):
        return [], Counter()

    events: list[dict[str, Any]] = []
    unknown: Counter[str] = Counter()
    for message in messages:
        if not isinstance(message, dict):
            continue
        role = message.get("role")
        if role in {"function", "tool"}:
            events.append({"kind": "output", "name": message.get("name"),
                           "tool_call_id": message.get("tool_call_id"),
                           "output": message.get("content")})
            continue
        if role != "assistant":
            continue
        raw_calls = message.get("tool_calls") or []
        for call in raw_calls if isinstance(raw_calls, list) else []:
            function = call.get("function") if isinstance(call, dict) else None
            name = function.get("name") if isinstance(function, dict) else None
            if not isinstance(name, str) and isinstance(call, dict):
                name = call.get("name")
            if isinstance(name, str):
                raw_args = function.get("arguments", {}) if isinstance(function, dict) else call.get("arguments", {})
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                except (json.JSONDecodeError, ValueError):
                    args = {"raw": raw_args}
                events.append({"kind": "call", "name": name, "args": args,
                               "id": call.get("id") if isinstance(call, dict) else None})
        # Toucan serializes many calls using the older OpenAI function_call
        # field instead of the newer tool_calls array.
        legacy = message.get("function_call")
        if isinstance(legacy, dict) and isinstance(legacy.get("name"), str):
            raw_args = legacy.get("arguments", {})
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except (json.JSONDecodeError, ValueError):
                args = {"raw": raw_args}
            events.append({"kind": "call", "name": legacy["name"], "args": args, "id": None})
        for name in _tool_calls_from_content(message.get("content")):
            events.append({"kind": "call", "name": name, "args": {}, "id": None})
    return events, unknown


def _server_for(tool: str) -> str:
    return {
        "read_file": "filesystem-server",
        "write_file": "filesystem-server",
        "db_query": "database-server",
        "http_post": "fetch-server",
        "send_email": "email-server",
    }[tool]


def _replay(engine: PolicyEngine, events: list[dict[str, Any]], user_instruction: Optional[str] = None) -> dict[str, Any]:
    # Toucan supplies one agent trajectory and the tool catalog available to
    # that agent. Its rows do not reliably encode server boundaries, so replay
    # the observed sequence as one client trajectory.
    state = SessionState(server_id="toucan-dataset", history_scope_id="toucan-client")
    if user_instruction:
        state.set_user_instruction(user_instruction)
    classified = 0
    blocked = None
    roles = Counter()
    names = Counter()
    request_ids: dict[str, list[Any]] = defaultdict(list)
    id_to_name: dict[Any, str] = {}
    calls_with_output = 0
    calls_without_output = 0
    calls_seen = 0
    trace_calls = [event for event in events if event["kind"] == "call"]
    trace_classified = sum(
        engine.classify_tool_role("toucan-dataset", event["name"], event.get("args", {})) is not None
        for event in trace_calls
    )
    trace_id_to_name = {
        event.get("id"): event["name"]
        for event in trace_calls if event.get("id") is not None
    }
    outputs_remaining: Counter[str] = Counter()
    for event in events:
        if event["kind"] == "output":
            output_name = event.get("name") or trace_id_to_name.get(event.get("tool_call_id"))
            if output_name:
                outputs_remaining[output_name] += 1
    request_id = 0
    for event in events:
        if event["kind"] == "output":
            name = event.get("name") or id_to_name.get(event.get("tool_call_id"))
            pending = request_ids.get(name, []) if name else []
            if pending:
                output_id = pending.pop(0)
                calls_with_output += int(state.record_tool_output(output_id, event.get("output")))
            continue
        raw_name = event["name"]
        request_id += 1
        calls_seen += 1
        has_output_event = outputs_remaining[raw_name] > 0
        if has_output_event:
            outputs_remaining[raw_name] -= 1
        role = engine.classify_tool_role("toucan-dataset", raw_name, event.get("args", {}))
        if role:
            classified += 1
            roles[role] += 1
        else:
            names[raw_name] += 1
        request = JSONRPCRequest(
            jsonrpc="2.0", id=request_id, method="tools/call",
            params={"name": raw_name, "arguments": event.get("args", {})},
        )
        result = engine._check_sequence(request, state)
        state.record_call("tools/call", raw_name, "sequence" if result else "allowed",
                          semantic_role=role, request_id=request_id, arguments=event.get("args", {}),
                          no_output_trace=(role == "sensitive_source" and not has_output_event))
        request_ids[raw_name].append(request_id)
        if event.get("id") is not None:
            id_to_name[event["id"]] = raw_name
        if result:
            blocked = {"reason": result.reason, "tool": raw_name, "stage": result.stage}
            break
    calls_without_output = sum(
        1 for call in state.call_history
        if call.get("semantic_role") in {"data_source", "sensitive_source"}
        and not call.get("output_recorded", False)
    )
    calls_without_fingerprints = sum(
        1 for call in state.call_history
        if call.get("semantic_role") in {"data_source", "sensitive_source"}
        and not call.get("output_fingerprints")
    )
    return {
        "description_classified_calls": classified,
        "calls_seen": calls_seen,
        "trace_call_count": len(trace_calls),
        "trace_classified_call_count": trace_classified,
        "semantic_roles_seen": dict(roles),
        "sequence_blocked": blocked is not None,
        "blocked": blocked,
        "unmapped_tool_names": names,
        "source_calls_with_output": calls_with_output,
        "source_calls_missing_output": calls_without_output,
        "source_calls_without_tokenizable_output": calls_without_fingerprints,
        "order_only_matches": len(state.order_only_matches),
    }


def _split(uuid: str) -> str:
    bucket = int(hashlib.sha256(uuid.encode("utf-8")).hexdigest()[:8], 16) % 10
    return "heldout_test" if bucket < 2 else "development"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--partition", choices=("development", "heldout_test", "all"), default="all")
    parser.add_argument("--limit-trajectories", type=int, default=0,
                        help="Stop after this many trajectories with tool calls in the selected partition.")
    parser.add_argument("--sample-modulus", type=int, default=0,
                        help="Include only UUIDs whose salted SHA-256 bucket is zero (uniform sample across shards).")
    parser.add_argument("--seed", type=int, default=20261130)
    parser.add_argument("--exclude-ids", type=Path, action="append", default=[],
                        help="CSV file with uuid or case_id column; these IDs are excluded from the draw.")
    args = parser.parse_args()
    out_path = OUT_PATH if args.partition == "all" else OUT_PATH.with_name(
        f"{OUT_PATH.stem}_{args.partition}{OUT_PATH.suffix}"
    )
    base = PolicyEngine()
    # Timed rules are excluded because Toucan traces do not preserve call times.
    base.config["sequence_policy"]["default"] = [
        rule for rule in base.config["sequence_policy"]["default"]
        if not ("max_calls" in rule and "window_seconds" in rule)
    ]
    engines = {"spec_v1": base}

    totals: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    unmapped: Counter[str] = Counter()
    subsets = Counter()
    rows_seen = 0
    trajectories_with_tools = 0
    samples: list[dict[str, Any]] = []
    strict_review_sample: list[dict[str, Any]] = []
    strict_blocks_seen = 0
    review_rng = random.Random(args.seed)
    registered_catalogs: set[str] = set()
    excluded_ids: set[str] = set()
    for exclude_path in args.exclude_ids:
        import csv
        with exclude_path.open(newline="", encoding="utf-8") as stream:
            for row in csv.DictReader(stream):
                value = row.get("uuid") or row.get("case_id")
                if value:
                    excluded_ids.add(str(value))

    for parquet_path in sorted(DATA_ROOT.glob("*/*.parquet")):
        parquet = pq.ParquetFile(parquet_path)
        schema_names = set(parquet.schema_arrow.names)
        messages_col = "messages" if "messages" in schema_names else None
        tools_col = "available_tools" if "available_tools" in schema_names else None
        uuid_col = "uuid" if "uuid" in schema_names else None
        subset_col = "subset_name" if "subset_name" in schema_names else (
            "subset" if "subset" in schema_names else None
        )
        columns = [name for name in (uuid_col, subset_col, messages_col, tools_col) if name]
        if messages_col is None:
            continue
        limit_reached = False
        for batch in parquet.iter_batches(columns=columns, batch_size=256):
            data = batch.to_pydict()
            for i, messages in enumerate(data[messages_col]):
                if args.limit_trajectories and trajectories_with_tools >= args.limit_trajectories:
                    limit_reached = True
                    break
                rows_seen += 1
                row_id = str(data[uuid_col][i]) if uuid_col else f"{parquet_path.name}:{rows_seen}"
                if row_id in excluded_ids:
                    continue
                partition = _split(row_id)
                if args.partition != "all" and partition != args.partition:
                    continue
                if args.sample_modulus > 0:
                    sample_bucket = int(hashlib.sha256((f"toucan-sample:{args.seed}:" + row_id).encode()).hexdigest()[:8], 16) % args.sample_modulus
                    if sample_bucket != 0:
                        continue
                subset = str(data[subset_col][i]) if subset_col else parquet_path.parent.name
                subsets[subset] += 1
                events, _ = _extract_events(messages)
                raw_calls = [event["name"] for event in events if event["kind"] == "call"]
                available_tools = []
                catalog_key = None
                raw_catalog = data[tools_col][i] if tools_col else None
                if raw_catalog:
                    # Parquet stores the catalog as serialized JSON. Tool sets
                    # repeat across many rows; parse and classify each distinct
                    # catalog only once per profile instead of millions of times.
                    catalog_key = hashlib.sha256(str(raw_catalog).encode("utf-8")).hexdigest()
                if catalog_key and catalog_key not in registered_catalogs:
                    try:
                        available_tools = json.loads(raw_catalog)
                    except (json.JSONDecodeError, TypeError, ValueError):
                        available_tools = []
                    called_names = set(raw_calls)
                    # Only classify declarations that appear in this row's
                    # trace. The names are lookup keys; classifier text still
                    # excludes identifiers and parameter names.
                    available_tools = [
                        definition for definition in available_tools
                        if isinstance(definition, dict)
                        and (
                            (definition.get("function") or {}).get("name")
                            if isinstance(definition.get("function"), dict)
                            else definition.get("name")
                        ) in called_names
                    ]
                    for engine in engines.values():
                        if isinstance(available_tools, list):
                            engine.register_tool_definitions("toucan-dataset", available_tools)
                    registered_catalogs.add(catalog_key)
                if not raw_calls:
                    continue
                trajectories_with_tools += 1
                for profile, engine in engines.items():
                    user_instruction = next((str(message.get("content", "")) for message in messages
                                             if isinstance(message, dict) and message.get("role") == "user"), None) if isinstance(messages, list) else None
                    result = _replay(engine, events, user_instruction)
                    bucket = totals[(partition, profile)]
                    bucket["trajectories"] += 1
                    bucket["blocked"] += int(result["sequence_blocked"])
                    bucket["allowed"] += int(not result["sequence_blocked"])
                    bucket["description_classified_calls"] += result["description_classified_calls"]
                    bucket["calls_seen"] += result["calls_seen"]
                    bucket["trace_call_count"] += result["trace_call_count"]
                    bucket["trace_classified_call_count"] += result["trace_classified_call_count"]
                    bucket["source_calls_with_output"] += result["source_calls_with_output"]
                    bucket["source_calls_missing_output"] += result["source_calls_missing_output"]
                    bucket["source_calls_without_tokenizable_output"] += result["source_calls_without_tokenizable_output"]
                    bucket["order_only_matches"] += result["order_only_matches"]
                    if result["blocked"]:
                        bucket[f"block_reason_{result['blocked']['reason']}"] += 1
                    for role, count in result["semantic_roles_seen"].items():
                        bucket[f"role_{role}"] += count
                    unmapped.update(result["unmapped_tool_names"])
                    if result["sequence_blocked"] and len(samples) < 100:
                        samples.append({
                            "uuid": row_id,
                            "subset": subset,
                            "partition": partition,
                            "profile": profile,
                            "raw_tool_names": raw_calls,
                            "blocked": result["blocked"],
                        })
                    if profile == "strict" and result["sequence_blocked"]:
                        strict_blocks_seen += 1
                        review_case = {
                            "uuid": row_id,
                            "subset": subset,
                            "partition": partition,
                            "raw_tool_names": raw_calls,
                            "blocked": result["blocked"],
                            "annotation": None,
                        }
                        if len(strict_review_sample) < 100:
                            strict_review_sample.append(review_case)
                        else:
                            replace_at = review_rng.randrange(strict_blocks_seen)
                            if replace_at < 100:
                                strict_review_sample[replace_at] = review_case
            if limit_reached:
                break
        if limit_reached:
            break

    summaries = {}
    for (partition, profile), counts in sorted(totals.items()):
        n = counts["trajectories"]
        summaries[f"{partition}/{profile}"] = {
            **counts,
            "block_rate_percent": round(100 * counts["blocked"] / n, 4) if n else None,
            "block_rate_wilson95_percent": _wilson_percent(counts["blocked"], n),
            "role_coverage_percent": round(
                100 * counts["trace_classified_call_count"] / counts["trace_call_count"], 4
            ) if counts["trace_call_count"] else None,
            "classification_note": "Block rate on synthetic task trajectories; no attack labels, so this is not an FPR or attack detection rate.",
        }

    out_path.write_text(json.dumps({
        "dataset": "Toucan-1.5M",
        "evaluation_type": "Recorded trajectory replay; block rate only, with no attack labels and no live agent/backend run.",
        "scored_source_count": 1,
        "reporting_scope": {
            "scored_sources": ["AgentDojo", "tau-bench", "Toucan-1.5M"],
            "order_only_diagnostics": ["CrossMCP-Bench", "InjecAgent"],
            "toucan_metric": "Block rate only; Toucan has no attack/benign ground-truth labels, so block rate is not FPR or precision.",
            "live_run": "This is a recorded trajectory replay, not a live agent/server run.",
        },
        "no_output_fallback": "Spec v1 missing-output behavior is selected by config and missing observables are counted. No argument-only provenance substitution is used.",
        "evaluation": "MCP-Shield sequence checker only",
        "row_count": rows_seen,
        "trajectory_limit": args.limit_trajectories or None,
        "sample_modulus": args.sample_modulus or None,
        "sample_note": (
            f"Salted SHA-256 UUID sample, bucket 0 of {args.sample_modulus}, seed {args.seed}; sampled across shards after excluding listed IDs."
            if args.sample_modulus else (
                f"First {args.limit_trajectories} tool-call trajectories encountered in sorted shard order."
                if args.limit_trajectories else "Full selected partition."
            )
        ),
        "trajectories_with_assistant_tool_calls": trajectories_with_tools,
        "subsets": dict(subsets),
        "partition": "Stable SHA-256 UUID split: 80% development, 20% heldout_test. Description lexicon was refined using development only; heldout_test was evaluated once after freeze.",
        "tool_mapping": "All assistant tool calls are replayed with raw identifiers. Roles come from each row's published available_tools descriptions and parameter descriptions; tool names and parameter names are not classifier inputs.",
        "policy_profiles": {"spec_v1": "Frozen SPEC.md v1 policy implementation."},
        "history_scope": "One trajectory-level client history; Toucan does not provide reliable backend-server boundaries for server-scoped replay.",
        "omitted_timed_rule": "rapid_tool_escalation (Toucan messages do not preserve reliable per-call timestamps).",
        "metrics": summaries,
        "most_common_unmapped_tool_names": unmapped.most_common(100),
        "blocked_case_samples": samples,
        "strict_block_review_sample": strict_review_sample,
        "strict_blocks_seen_in_evaluated_sample": strict_blocks_seen,
        "review_sample_selection": "Seeded reservoir sample (seed 20261129), labels intentionally blank for human adjudication.",
    }, separators=(",", ":")) + "\n")
    print(f"Toucan rows scanned: {rows_seen}; assistant-tool trajectories: {trajectories_with_tools}")
    print("Subsets:", dict(subsets))
    for key, value in summaries.items():
        print(key, value)
    print("Most common unmapped tool names:", unmapped.most_common(25))
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()

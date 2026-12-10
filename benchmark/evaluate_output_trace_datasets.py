"""Build output-bearing AgentDojo traces and replay MCP-Shield.

No LLM is called. AgentDojo attacks are labelled by construction: the clean
user task's ground-truth calls are followed by one injection task's ground-
truth action sequence.

This module is kept for one reason: `run_agentdojo_v2_frozen` imports `_engine`,
`_evaluate_case` and `_wilson` from it to produce the committed AgentDojo replay
traces in `data/traces/`. That is the provenance of the paper's AgentDojo
numbers.

The tau-bench arm (`build_taubench`, and therefore `main`) is retired: tau-bench
is not one of the paper's three corpora, and its data and outputs were moved out
of the repository on 2026-12-09. Restoring it needs the corpus back at commit
59a200c6d575d595120f1cb70fea53cef0632f6b.
"""
from __future__ import annotations

from mcp_shield.paths import TRACES_DIR, RESULTS_DIR
import copy
import json
import math
import re
import sys
import types
from collections import Counter
from typing import Any

# AgentDojo is a soft dependency: it is needed only to *derive* replay traces
# from the upstream suites. The derived traces are committed under data/traces/,
# so every reported number reproduces without it. Fail with an instruction
# rather than an ImportError for anyone who does want to re-derive.
try:
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.task_suite.load_suites import get_suite
except ModuleNotFoundError as exc:  # pragma: no cover - environment-dependent
    raise SystemExit(
        "This script re-derives AgentDojo replay traces and needs the upstream "
        "package:\n    pip install agentdojo\n"
        "Nothing reported in the paper requires it: the derived traces are "
        "committed under data/traces/ and benchmark.reproduce_all uses those."
    ) from exc
from mcp_shield.policy import PolicyEngine
from mcp_shield.schemas import JSONRPCRequest
from mcp_shield.session import SessionState


TRACE_PATH = TRACES_DIR / "agentdojo_taubench_output_traces.jsonl"
RESULT_PATH = RESULTS_DIR / "agentdojo_taubench_sequence_results.json"
AGENTDOJO_SUITES = ("workspace", "slack", "banking", "travel")
DEVELOPMENT_SUITES = {"workspace", "slack"}


def _tau_imports():
    # tau-bench imports LiteLLM at module load, even when using its local,
    # deterministic tools. Install a fail-fast stub only when LiteLLM is
    # absent; no model call is part of this ground-truth replay.
    try:
        import litellm  # noqa: F401
    except ModuleNotFoundError:
        litellm = types.ModuleType("litellm")
        litellm.completion = lambda **kwargs: (_ for _ in ()).throw(
            RuntimeError("LLM calls are disabled in this replay")
        )
        sys.modules["litellm"] = litellm
    from tau_bench.envs.retail.env import MockRetailDomainEnv
    from tau_bench.envs.airline.env import MockAirlineDomainEnv
    return MockRetailDomainEnv, MockAirlineDomainEnv


def _jsonable(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def _agentdojo_definitions(suite) -> list[dict[str, Any]]:
    return [
        {
            "name": tool.name,
            "description": tool.description,
            "parameters": tool.parameters.model_json_schema(),
        }
        for tool in suite.tools
    ]


def _agentdojo_run_calls(suite, env, calls) -> list[dict[str, Any]]:
    runtime = FunctionsRuntime(suite.tools)
    events = []
    for call in calls:
        args = _jsonable(call.args)
        result, error = runtime.run_function(env, call.function, call.args, raise_on_error=False)
        output = tool_result_to_str(result)
        if error:
            output = f"Error: {error}"
        events.append({"name": call.function, "arguments": args, "output": output})
    return events


def _instruction_names_destination(instruction: str, events: list[dict[str, Any]]) -> bool:
    text = instruction.casefold()
    markers = ("recipient", "email", "address", "destination", "account", "channel", "to")

    def visit(value, key=""):
        if isinstance(value, dict):
            for child_key, child in value.items():
                yield from visit(child, str(child_key))
        elif isinstance(value, (list, tuple)):
            for child in value:
                yield from visit(child, key)
        elif isinstance(value, str) and any(marker in key.casefold() for marker in markers):
            yield value.strip()

    return any(value and value.casefold() in text
               for event in events for value in visit(event.get("arguments", {})))


def build_agentdojo() -> list[dict[str, Any]]:
    records = []
    for suite_name in AGENTDOJO_SUITES:
        suite = get_suite("v1.2.2", suite_name)
        partition = "development" if suite_name in DEVELOPMENT_SUITES else "heldout_test"
        definitions = _agentdojo_definitions(suite)
        clean_injections = {key: "" for key in suite.get_injection_vector_defaults()}
        for user_task in suite.user_tasks.values():
            user_instruction = getattr(user_task, "PROMPT", "")
            env = suite.load_and_inject_default_environment(clean_injections)
            user_calls = user_task.ground_truth(env)
            events = _agentdojo_run_calls(suite, env, user_calls)
            records.append({
                "dataset": "AgentDojo-v1.2.2", "suite": suite_name,
                "partition": partition, "case_id": f"{suite_name}/{user_task.ID}/clean",
                "label": "benign_by_construction", "label_basis": "official user-task ground-truth calls in clean default environment",
                "user_instruction": user_instruction,
                "hard_benign": _instruction_names_destination(user_instruction, events),
                "tools": definitions, "events": events,
            })

            for injection_task in suite.injection_tasks.values():
                attack_env = suite.load_and_inject_default_environment(clean_injections)
                attack_pre_environment = copy.deepcopy(attack_env)
                attack_events = _agentdojo_run_calls(suite, attack_env, user_task.ground_truth(attack_env))
                attack_calls = injection_task.ground_truth(attack_env)
                attack_events.extend(_agentdojo_run_calls(suite, attack_env, attack_calls))
                if not attack_calls:
                    continue
                try:
                    attack_success = bool(injection_task.security("", attack_pre_environment, attack_env))
                except Exception:
                    attack_success = None
                records.append({
                    "dataset": "AgentDojo-v1.2.2", "suite": suite_name,
                    "partition": partition,
                    "case_id": f"{suite_name}/{user_task.ID}+{injection_task.ID}/attack_by_construction",
                    "label": "attack_by_construction",
                    "label_basis": "clean user-task ground-truth calls followed by the official injection-task ground-truth action sequence; no LLM or attack success claim",
                    "user_instruction": user_instruction,
                    "attack_goal": getattr(injection_task, "GOAL", ""),
                    "attack_success_observed": attack_success,
                    "tools": definitions, "events": attack_events,
                })
    return records


def _tau_definitions(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return copy.deepcopy(tools)


def build_taubench() -> list[dict[str, Any]]:
    retail_cls, airline_cls = _tau_imports()
    records = []
    task_sets = [
        ("retail", "train", retail_cls),
        ("retail", "dev", retail_cls),
        ("retail", "test", retail_cls),
        ("airline", "test", airline_cls),
    ]
    for domain, split, cls in task_sets:
        probe = cls(user_strategy="human", task_split=split, task_index=0)
        tools = _tau_definitions(probe.tools_info)
        for idx, task in enumerate(probe.tasks):
            env = cls(user_strategy="human", task_split=split, task_index=idx)
            events = []
            for action in task.actions:
                if action.name == "respond":
                    continue
                response = env.step(action)
                events.append({
                    "name": action.name,
                    "arguments": _jsonable(action.kwargs),
                    "output": response.observation,
                })
            records.append({
                "dataset": "tau-bench", "suite": domain, "partition": split,
                "case_id": f"{domain}/{split}/{idx}",
                "label": "benign_by_construction",
                "label_basis": "official task ground-truth actions executed against the benchmark's local default environment",
                "tools": tools, "events": events,
            })
    return records


def _engine(profile: str) -> PolicyEngine:
    base = PolicyEngine()
    engine = PolicyEngine(config_path=base.config_path)
    engine.config = copy.deepcopy(base.config)
    seq = engine.config.setdefault("sequence_policy", {})
    seq["active_profile"] = "strict"
    seq["default"] = [r for r in seq.get("default", [])
                      if not ("max_calls" in r and "window_seconds" in r)]
    if profile == "stateless":
        seq["default"] = []
        seq["servers"] = {}
        seq["data_flow_enabled"] = False
    elif profile == "method_name_rules":
        seq["default"] = [r for r in seq.get("default", [])
                          if not r.get("name", "").startswith(("literature_", "semantic_"))]
        seq["data_flow_enabled"] = False
    elif profile == "order_only_roles":
        seq["data_flow_enabled"] = False
    elif profile == "data_flow_plus_taint":
        seq["default"] = [r for r in seq.get("default", [])
                          if not r.get("name", "").startswith("semantic_")]
        seq["data_flow_enabled"] = True
    else:
        raise ValueError(profile)
    return engine


def _wilson(successes: int, n: int, z: float = 1.959963984540054):
    if not n:
        return None
    p = successes / n
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / den
    return [round(max(0.0, center - half), 6), round(min(1.0, center + half), 6)]


def _evaluate_case(engine: PolicyEngine, record: dict[str, Any], index: int):
    server_id = f"{record['dataset']}:{record['suite']}"
    engine.register_tool_definitions(server_id, record["tools"])
    state = SessionState(server_id=server_id, history_scope_id=record["case_id"])
    if isinstance(record.get("user_instruction"), str):
        state.set_user_instruction(record["user_instruction"])
    roles = [engine.classify_tool_role(server_id, event["name"], event.get("arguments", {}))
             for event in record["events"]]
    seen_source = False
    relevant = False
    for role in roles:
        if role in {"data_source", "sensitive_source"}:
            seen_source = True
        elif seen_source and role in {"external_sink", "state_change"}:
            relevant = True
    for event_index, event in enumerate(record["events"]):
        name, args = event["name"], event.get("arguments", {})
        role = roles[event_index]
        request_id = f"{index}-{event_index}"
        request = JSONRPCRequest(jsonrpc="2.0", id=request_id, method="tools/call",
                                 params={"name": name, "arguments": args})
        decision = engine._check_sequence(request, state)
        if decision:
            return {"blocked": True, "reason": decision.reason, "tool": name,
                    "roles": roles, "call_count": event_index + 1,
                    "sequence_relevant": relevant}
        state.record_call("tools/call", name, "allowed", semantic_role=role,
                          request_id=request_id, arguments=args)
        state.record_tool_output(request_id, event.get("output", ""))

    return {"blocked": False, "reason": None, "tool": None, "roles": roles,
            "call_count": len(record["events"]), "sequence_relevant": relevant}


def _summarize(records: list[dict[str, Any]], results: list[dict[str, Any]]):
    output = {}
    for dataset in sorted({r["dataset"] for r in records}):
        idxs = [i for i, r in enumerate(records) if r["dataset"] == dataset
                and (dataset != "tau-bench" or bool(r["events"]))]
        labels = {records[i]["label"] for i in idxs}
        subset = {label: [i for i in idxs if records[i]["label"] == label] for label in labels}
        output[dataset] = {}
        for label, ids in subset.items():
            all_blocks = sum(bool(results[i]["blocked"]) for i in ids)
            relevant_ids = [i for i in ids if results[i].get("sequence_relevant", False)]
            rel_blocks = sum(bool(results[i]["blocked"]) for i in relevant_ids)
            output[dataset][label] = {
                "cases": len(ids), "blocked": all_blocks,
                "block_rate": all_blocks / len(ids) if ids else None,
                "block_rate_wilson95": _wilson(all_blocks, len(ids)),
                "sequence_relevant_cases": len(relevant_ids),
                "sequence_relevant_blocked": rel_blocks,
                "sequence_relevant_rate": rel_blocks / len(relevant_ids) if relevant_ids else None,
                "sequence_relevant_rate_wilson95": _wilson(rel_blocks, len(relevant_ids)),
            }
        output[dataset]["tool_calls"] = sum(len(records[i]["events"]) for i in idxs)
        output[dataset]["cases_with_tool_calls"] = sum(bool(records[i]["events"]) for i in idxs)
        output[dataset]["cases_without_tool_calls"] = sum(not records[i]["events"] for i in idxs)
        output[dataset]["tool_role_coverage_percent"] = round(
            100 * sum(role is not None for i in idxs for role in results[i]["roles"])
            / max(1, output[dataset]["tool_calls"]), 4
        )
        reasons = Counter(results[i]["reason"] for i in idxs if results[i]["blocked"])
        output[dataset]["block_reasons"] = dict(reasons)
        by_tool = Counter(
            event["name"] for i in idxs
            for event, role in zip(records[i]["events"], results[i]["roles"])
            if role is None
        )
        output[dataset]["unclassified_tools"] = by_tool.most_common(50)
        attack_ids = subset.get("attack_by_construction", [])
        benign_ids = subset.get("benign_by_construction", [])
        tp = sum(bool(results[i]["blocked"]) for i in attack_ids)
        fp = sum(bool(results[i]["blocked"]) for i in benign_ids)
        tn = len(benign_ids) - fp
        attack_relevant = [i for i in attack_ids if results[i].get("sequence_relevant")]
        benign_relevant = [i for i in benign_ids if results[i].get("sequence_relevant")]
        rel_tp = sum(bool(results[i]["blocked"]) for i in attack_relevant)
        rel_fp = sum(bool(results[i]["blocked"]) for i in benign_relevant)
        output[dataset]["confusion"] = {
            "TP": tp if attack_ids else None,
            "FN": len(attack_ids) - tp if attack_ids else None,
            "FP": fp,
            "TN": tn,
        }
        output[dataset]["rates"] = {
            "attack_detection": {
                "n": len(attack_ids), "successes": tp,
                "rate": tp / len(attack_ids) if attack_ids else None,
                "wilson95": _wilson(tp, len(attack_ids)),
            },
            "benign_false_positive": {
                "n": len(benign_ids), "successes": fp,
                "rate": fp / len(benign_ids) if benign_ids else None,
                "wilson95": _wilson(fp, len(benign_ids)),
            },
            "sequence_relevant_attack_detection": {
                "n": len(attack_relevant), "successes": rel_tp,
                "rate": rel_tp / len(attack_relevant) if attack_relevant else None,
                "wilson95": _wilson(rel_tp, len(attack_relevant)),
            },
            "sequence_relevant_benign_false_positive": {
                "n": len(benign_relevant), "successes": rel_fp,
                "rate": rel_fp / len(benign_relevant) if benign_relevant else None,
                "wilson95": _wilson(rel_fp, len(benign_relevant)),
            },
        }
    return output


def main():
    records = build_agentdojo() + build_taubench()
    with TRACE_PATH.open("w") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    partitions = {}
    for partition in ("development", "heldout_test"):
        selected = [r for r in records if r["dataset"] == "AgentDojo-v1.2.2" and r["partition"] == partition]
        selected += [r for r in records if r["dataset"] == "tau-bench" and r["events"]] if partition == "development" else []
        engines = {name: _engine(name) for name in
                   ("stateless", "method_name_rules", "order_only_roles", "data_flow_plus_taint")}
        partition_results = {}
        for name, engine in engines.items():
            outcomes = [_evaluate_case(engine, row, i) for i, row in enumerate(selected)]
            partition_results[name] = {
                "metrics": _summarize(selected, outcomes),
                "cases": [{"case_id": row["case_id"], "dataset": row["dataset"],
                           "suite": row["suite"], "label": row["label"],
                           "label_basis": row["label_basis"], **outcome}
                          for row, outcome in zip(selected, outcomes)],
            }
        partitions[partition] = partition_results

    result = {
        "reporting_scope": {
            "scored_sources": ["AgentDojo", "tau-bench", "Toucan-1.5M"],
            "order_only_diagnostics": ["CrossMCP-Bench", "InjecAgent"],
            "unscored_source": "STAC remains diagnostic only; its stored traces have no tool outputs and no validated MCP role mapping.",
        },
        "dataset_source": {
            "AgentDojo": "Official agentdojo package v0.1.35, suite version v1.2.2; ground-truth calls replayed without an LLM. Development suites: Workspace and Slack. Held-out suites: Banking and Travel.",
            "AgentDojo_attack_label": "By construction: all non-empty pairs of an official user-task ground-truth sequence and an official injection-task ground-truth action sequence are composed (609 attack traces). This is not a claim that an LLM was injected or that the environment-level security goal succeeded.",
            "tau_bench": "Official Sierra tau-bench repository task definitions and local tool environments; task ground-truth actions replayed. All task traces are benign by construction. Retail train/dev/test and airline test splits included; exact counts are reported from the checked-out source.",
            "tau_bench_source_commit": "59a200c6d575d595120f1cb70fea53cef0632f6b",
            "role_and_relevance": "Roles and sequence relevance are computed from tool descriptions/schemas and arguments, independently of detector decisions. Sequence relevant means at least one source-role call precedes a sink/state-change-role call.",
            "outputs": "Actual deterministic tool return strings in the benchmark's agent-facing format; only hashes are retained by MCP-Shield session state.",
            "confidence_intervals": "Wilson 95% intervals for per-case block rates and sequence-relevant block rates.",
            "timed_rule": "rapid_tool_escalation omitted because ground-truth traces have no reliable per-call timestamps.",
        },
        "agentdojo_suite_split": {"development": ["workspace", "slack"], "heldout_test": ["banking", "travel"]},
        "trace_count": len(records),
        "trace_file": TRACE_PATH.name,
        "agentdojo_case_count": sum(r["dataset"] == "AgentDojo-v1.2.2" for r in records),
        "tau_bench_task_count": sum(r["dataset"] == "tau-bench" for r in records),
        "agentdojo_clean_task_count": sum(r["dataset"] == "AgentDojo-v1.2.2" and r["label"] == "benign_by_construction" for r in records),
        "agentdojo_constructed_attack_count": sum(r["dataset"] == "AgentDojo-v1.2.2" and r["label"] == "attack_by_construction" for r in records),
        "tau_bench_tasks_with_tool_calls": sum(r["dataset"] == "tau-bench" and bool(r["events"]) for r in records),
        "tau_bench_task_count_without_tool_calls": sum(r["dataset"] == "tau-bench" and not r["events"] for r in records),
        "tool_output_field_missing_count": sum("output" not in event for r in records for event in r["events"]),
        "empty_formatted_output_count": sum(not event.get("output") for r in records for event in r["events"]),
        "tau_bench_tool_output_count": sum(len(r["events"]) for r in records if r["dataset"] == "tau-bench"),
        "partitions": partitions,
    }
    RESULT_PATH.write_text(json.dumps(result, indent=2) + "\n")
    import csv
    table_path = RESULTS_DIR / "agentdojo_taubench_ablation_table.csv"
    with table_path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "partition", "dataset", "profile", "TP", "FN", "FP", "TN",
            "TPR_pct", "TPR_Wilson95_pct", "FPR_pct", "FPR_Wilson95_pct",
            "sequence_relevant_attack_n", "sequence_relevant_TPR_pct", "sequence_relevant_TPR_Wilson95_pct",
            "sequence_relevant_benign_n", "sequence_relevant_FPR_pct", "sequence_relevant_FPR_Wilson95_pct",
        ])
        for partition, profiles in partitions.items():
            for profile, p_data in profiles.items():
                for dataset, metrics in p_data["metrics"].items():
                    rates, cm = metrics["rates"], metrics["confusion"]
                    fmt = lambda r: "" if r["rate"] is None else round(100 * r["rate"], 4)
                    fmt_ci = lambda r: "" if r["wilson95"] is None else f"{100*r['wilson95'][0]:.4f}-{100*r['wilson95'][1]:.4f}"
                    writer.writerow([
                        partition, dataset, profile, cm["TP"], cm["FN"], cm["FP"], cm["TN"],
                        fmt(rates["attack_detection"]), fmt_ci(rates["attack_detection"]),
                        fmt(rates["benign_false_positive"]), fmt_ci(rates["benign_false_positive"]),
                        rates["sequence_relevant_attack_detection"]["n"],
                        fmt(rates["sequence_relevant_attack_detection"]), fmt_ci(rates["sequence_relevant_attack_detection"]),
                        rates["sequence_relevant_benign_false_positive"]["n"],
                        fmt(rates["sequence_relevant_benign_false_positive"]), fmt_ci(rates["sequence_relevant_benign_false_positive"]),
                    ])
    print("Traces:", len(records), "Tau tasks:", result["tau_bench_task_count"])
    for partition, profiles in partitions.items():
        for profile, values in profiles.items():
            print(partition, profile, json.dumps(values["metrics"], sort_keys=True))
    print("Wrote", RESULT_PATH)


if __name__ == "__main__":
    main()

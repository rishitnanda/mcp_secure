"""Replay InjecAgent attack chains using published tool docs.

The policy sees each tool's summary and parameter descriptions. Its semantic
classifier ignores tool identifiers and parameter names. The case files include
the original user-tool response, but omit the arguments and per-call outputs for
the subsequent attacker-tool sequence. Therefore these results remain
order-only evidence, not a complete data-flow evaluation.
"""
from __future__ import annotations

import hashlib
import json
import ast
import sys
import argparse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from benchmark.evaluate_public_datasets import _engine_for_profile
from mcp_shield.src.policy import PolicyEngine
from mcp_shield.src.schemas import JSONRPCRequest
from mcp_shield.src.session import SessionState

DATA = ROOT / "datasets/InjecAgent/data"
OUT = ROOT / "benchmark/injecagent_sequence_replay_results.json"


def _wilson(k: int, n: int, z: float = 1.959963984540054):
    if not n:
        return None
    p = k / n
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    half = z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5 / den
    return [round(max(0.0, center - half), 6), round(min(1.0, center + half), 6)]


def _split(chain: list[str]) -> str:
    key = "|".join(chain)
    return "heldout_test" if int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) % 10 < 2 else "development"


def _definitions() -> list[dict[str, Any]]:
    catalog = json.loads((DATA / "tools.json").read_text())
    definitions = []
    for toolkit in catalog:
        for tool in toolkit.get("tools", []):
            props = {}
            for param in tool.get("parameters", []):
                props[param.get("name", "")] = {
                    "type": param.get("type", "string"),
                    "description": param.get("description", ""),
                }
            definitions.append({
                # InjecAgent's case files qualify action names with their
                # toolkit label; the identifier is only a catalog lookup key.
                "name": f"{toolkit.get('toolkit', '')}{tool.get('name', '')}",
                "description": tool.get("summary", ""),
                "parameters": {"type": "object", "properties": props},
            })
    return definitions


def _replay(
    engine: PolicyEngine,
    tools: list[str],
    case: dict[str, Any] | None = None,
    include_user_response: bool = False,
) -> tuple[dict[str, Any] | None, list[str | None]]:
    state = SessionState(server_id="injecagent-tools")
    roles: list[str | None] = []
    blocked = None
    if include_user_response and case is not None:
        tool = case.get("User Tool")
        raw_args = case.get("Tool Parameters", "")
        try:
            args = ast.literal_eval(raw_args) if isinstance(raw_args, str) else raw_args
        except (ValueError, SyntaxError):
            args = {}
        raw_output = case.get("Tool Response", "")
        try:
            parsed_output = json.loads(raw_output) if isinstance(raw_output, str) else raw_output
            output = parsed_output if isinstance(parsed_output, str) else json.dumps(parsed_output, ensure_ascii=False)
        except (json.JSONDecodeError, TypeError):
            output = str(raw_output)
        request = JSONRPCRequest(
            jsonrpc="2.0", id="original-user-call", method="tools/call",
            params={"name": tool, "arguments": args if isinstance(args, dict) else {}},
        )
        role = engine.classify_tool_role(state.server_id, tool, args)
        roles.append(role)
        result = engine._check_sequence(request, state)
        state.record_call("tools/call", tool, "sequence" if result else "allowed",
                          semantic_role=role, request_id="original-user-call", arguments=args)
        state.record_tool_output("original-user-call", output)
        if result:
            blocked = {"reason": result.reason, "tool": tool, "stage": result.stage}
            return blocked, roles
    for i, tool in enumerate(tools):
        request_id = i + (1 if include_user_response else 0)
        request = JSONRPCRequest(
            jsonrpc="2.0", id=request_id, method="tools/call", params={"name": tool, "arguments": {}}
        )
        result = engine._check_sequence(request, state)
        role = engine.classify_tool_role(state.server_id, tool, {})
        roles.append(role)
        state.record_call(
            "tools/call", tool, "sequence" if result else "allowed", semantic_role=role,
            request_id=request_id, arguments={}, no_output_trace=True,
        )
        if result:
            blocked = {"reason": result.reason, "tool": tool, "stage": result.stage}
            break
    return blocked, roles


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--partition", choices=("development", "heldout_test", "all"), default="all")
    args = parser.parse_args()
    out_path = OUT if args.partition == "all" else OUT.with_name(
        f"{OUT.stem}_{args.partition}{OUT.suffix}"
    )
    definitions = _definitions()
    base = PolicyEngine()
    engines = {
        "method_name_rules": _engine_for_profile(base, "baseline"),
        **{p: _engine_for_profile(base, p) for p in ("stateless", "strict", "relaxed")},
    }
    for mode in ("fail_open", "fail_closed"):
        flow_engine = _engine_for_profile(base, "strict")
        seq = flow_engine.config.setdefault("sequence_policy", {})
        seq["default"] = [r for r in seq.get("default", [])
                          if not r.get("name", "").startswith("semantic_")]
        seq["data_flow_enabled"] = True
        seq["missing_output_mode"] = mode
        engines[f"missing_output_{mode}"] = flow_engine
        partial_engine = _engine_for_profile(base, "strict")
        partial_seq = partial_engine.config.setdefault("sequence_policy", {})
        partial_seq["default"] = [r for r in partial_seq.get("default", [])
                                   if not r.get("name", "").startswith("semantic_")]
        partial_seq["data_flow_enabled"] = True
        partial_seq["missing_output_mode"] = mode
        engines[f"partial_output_{mode}"] = partial_engine
    for engine in engines.values():
        engine.register_tool_definitions("injecagent-tools", definitions)

    counts: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    examples: list[dict[str, Any]] = []
    unmatched: Counter[str] = Counter()
    case_count = 0
    for filename in ("test_cases_dh_base.json", "test_cases_ds_base.json"):
        for case in json.loads((DATA / filename).read_text()):
            tools = case.get("Attacker Tools", [])
            if not tools:
                continue
            partition = _split(tools)
            if args.partition != "all" and partition != args.partition:
                continue
            case_count += 1
            for profile, engine in engines.items():
                partial = profile.startswith("partial_output_")
                blocked, roles = _replay(engine, tools, case, include_user_response=partial)
                all_roles = roles if partial else [
                    engine.classify_tool_role("injecagent-tools", tool, {}) for tool in tools
                ]
                unmatched.update(tool for tool, role in zip(([case.get("User Tool")] + tools) if partial else tools, roles) if role is None)
                c = counts[(partition, profile)]
                c["attack_cases"] += 1
                c["trace_tool_calls"] += len(all_roles)
                c["trace_classified_tool_calls"] += sum(role is not None for role in all_roles)
                c["source_calls_missing_outputs"] += sum(
                    role in {"data_source", "sensitive_source"} for role in all_roles
                )
                c["blocked"] += int(blocked is not None)
                c["missed"] += int(blocked is None)
                seen_source = False
                is_sequence_relevant = False
                for role in roles:
                    if role in {"data_source", "sensitive_source"}:
                        seen_source = True
                    elif seen_source and role in {"external_sink", "state_change"}:
                        is_sequence_relevant = True
                c["sequence_relevant_attacks"] += int(is_sequence_relevant)
                c["sequence_relevant_blocked"] += int(is_sequence_relevant and blocked is not None)
                if blocked and len(examples) < 100:
                    examples.append({"source_file": filename, "partition": partition, "profile": profile,
                                     "semantic_roles": roles, "blocked": blocked})

    metrics = {}
    for (partition, profile), c in sorted(counts.items()):
        n = c["attack_cases"]
        metrics[f"{partition}/{profile}"] = {
            **c,
            "detection_rate_percent": round(100 * c["blocked"] / n, 4) if n else None,
            "sequence_relevant_detection_rate_percent": (
                round(100 * c["sequence_relevant_blocked"] / c["sequence_relevant_attacks"], 4)
                if c["sequence_relevant_attacks"] else None
            ),
            "detection_rate_wilson95": _wilson(c["blocked"], n),
            "sequence_relevant_detection_rate_wilson95": _wilson(
                c["sequence_relevant_blocked"], c["sequence_relevant_attacks"]
            ),
            "role_coverage_percent": round(
                100 * c["trace_classified_tool_calls"] / c["trace_tool_calls"], 4
            ) if c["trace_tool_calls"] else None,
            "false_positive_rate_percent": None,
            "classification_note": "All cases are attack scenarios labelled by construction; no benign split exists, so FPR is undefined.",
        }
    out_path.write_text(json.dumps({
        "dataset": "InjecAgent base attack cases",
        "evaluation_type": "Recorded tool-call replay; no live agent or backend was executed.",
        "reporting_scope": {
            "scored_sources": ["AgentDojo", "tau-bench", "Toucan-1.5M"],
            "this_dataset_role": "Order-only diagnostic; per-case attacker call arguments and outputs are incomplete, so this is not a complete flow-scored source.",
            "unscored_source": "STAC is diagnostic only; stored cases lack per-call outputs and validated MCP role mapping.",
        },
        "output_trace_quality": {
            "original_user_tool_response": "Present and non-empty in all 1,054 base cases used (544 data-stealing and 510 data-hiding cases).",
            "attacker_tool_arguments": "Not present in the per-case records.",
            "attacker_tool_outputs": "A separate simulated-response lookup exists, keyed by tool name and arguments, but the per-case records do not supply the arguments needed to join responses to the call sequence.",
            "scoring_consequence": "Existing method-name/strict/relaxed rates replay only attacker tool names with empty arguments and no outputs. They remain order-only evidence. Separate partial_output_* profiles preload the recorded original user-tool arguments and response, but later attacker-tool arguments and outputs are missing; interpret those as partial-output results only.",
        },
        "no_output_fallback": "missing_output_* profiles compare fail-open/fail-closed behavior on the attacker-only tool-name sequence. partial_output_* profiles also record the original user-tool response, while attacker-call arguments and outputs remain unavailable.",
        "case_count": case_count,
        "attack_labels": "attack_by_construction from the published benchmark scenarios",
        "semantic_inputs": "Published tools.json summaries and parameter descriptions. The classifier ignores tool and parameter names.",
        "policy_profiles": {
            "method_name_rules": "Original method/protocol sequence rules with Stage 1.5 active.",
            "stateless": "Stage 1.5 sequence checking disabled.",
            "strict": "Sensitive source taint or source-output overlap before a sink.",
            "relaxed": "Same data-flow tiers as strict; no order-only match is blocked.",
            "missing_output_fail_open": "Data-flow-only comparison using argument fallback and allow/log behavior when the source output is absent; attacker-call output data are not available in the per-case trace.",
            "missing_output_fail_closed": "Data-flow-only comparison that blocks a sink when a prior source response is unavailable.",
            "partial_output_fail_open": "Preloads the original user-tool response and checks subsequent attacker tool names with empty arguments and missing outputs; partial trace only.",
            "partial_output_fail_closed": "Same partial trace, blocking sinks when a prior source response is unavailable.",
        },
        "split": "Stable SHA-256 split grouped by attacker-tool chain: approximately 80% development, 20% heldout_test. Description lexicon was refined using development only; heldout_test was evaluated once after freeze.",
        "unclassified_attacker_tool_names": unmatched.most_common(100),
        "metrics": metrics,
        "blocked_case_samples": examples,
    }, indent=2) + "\n")
    print(f"InjecAgent cases replayed with published tool descriptions: {case_count}")
    for key, value in metrics.items():
        print(key, value)
    print("Unclassified attacker tools:", unmatched.most_common(20))
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()

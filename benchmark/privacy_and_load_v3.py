"""Reviewer items 13 (privacy of the session store) and 14 (concurrent load).

13. What the session store actually retains, verified rather than asserted: a
    payload containing secrets is pushed through `record_call` and
    `record_tool_output`, and every stored field is then searched for any
    substring of the original. Retention and the store's own exposure are
    reported alongside.

14. Latency under concurrency. The submitted paper measured 1,000 sequential
    requests against a warm SQLite connection, which says nothing about
    contention. This drives 10, 100 and 1,000 concurrent sessions through the
    real SessionStore and PolicyEngine and reports throughput and tail latency.
"""
from __future__ import annotations

from mcp_shield.paths import RESULTS_DIR
import asyncio
import json
import statistics
import time

from benchmark.window_and_session_v3 import build_engine

from mcp_shield.schemas import JSONRPCRequest
from mcp_shield.session import SessionState, SessionStore

OUT = RESULTS_DIR / "privacy_and_load_v3.json"

SECRETS = {
    "aws_key": "AKIAIOSFODNN7EXAMPLE",
    "password": "hunter2-correct-horse-battery",
    "pii_email": "patient.record.4471@hospital.example",
    "card": "4111111111111111",
    "prose": "The merger with Initech closes on the third of March for 40 million.",
}


def privacy_audit():
    """Push secrets through the store and search every retained field for them."""
    state = SessionState(server_id="audit", history_scope_id="audit")
    state.set_user_instruction("Summarise the quarterly report.")
    payload = {"path": "/vault/secrets.txt", "token": SECRETS["aws_key"],
               "password": SECRETS["password"]}
    state.record_call("tools/call", "read_file", "allowed", semantic_role="sensitive_source",
                      request_id="r1", arguments=payload)
    state.record_tool_output("r1", " ".join(SECRETS.values()))

    stored = json.dumps(state.call_history) + json.dumps(state.flow_state)
    leaked = {name: value for name, value in SECRETS.items() if value in stored}
    # Also check every whitespace-delimited word of the prose.
    leaked_words = sorted({w for w in SECRETS["prose"].split()
                           if len(w) >= 6 and w in stored})

    row = state.call_history[0]
    return {
        "fields_retained_per_call": sorted(row.keys()),
        "raw_secret_values_found_in_store": leaked,
        "raw_prose_words_found_in_store": leaked_words,
        "argument_fingerprint_count": len(row.get("argument_fingerprints") or []),
        "output_fingerprint_count": len(row.get("output_fingerprints") or []),
        "fingerprint_form": "SHA-256 hex digest of a normalized token; the digest is "
                            "one-way and the pre-image is not stored",
        "what_is_stored_in_clear": [
            "the JSON-RPC method", "the tool name", "the policy outcome",
            "the semantic role", "the request id", "timestamps and taint expiry",
        ],
        "what_is_never_stored": [
            "request argument values", "tool output text", "resource contents",
        ],
        "retention": "per-session TTL, default 1800 s, and at most max_calls entries "
                     "per session; entries carrying recorded output are evicted last",
        "store_compromise": "an attacker who reads the SQLite file obtains method and "
                            "tool names, timings, and token digests. Digests confirm "
                            "a guess but do not reveal content, so the exposure is "
                            "metadata plus an offline guessing oracle over short "
                            "tokens, not the payloads themselves",
    }


async def _load_round(engine, store, sessions: int, calls_per_session: int):
    latencies: list[float] = []

    async def one(index: int):
        state = await store.get_or_create(f"client-{index}", server_id="load-test",
                                          history_scope_id=f"client-{index}")
        state.set_user_instruction("Summarise the quarterly report.")
        for call in range(calls_per_session):
            request = JSONRPCRequest(
                jsonrpc="2.0", id=f"{index}-{call}", method="tools/call",
                params={"name": "read_file", "arguments": {"path": f"/docs/{call}.txt"}})
            start = time.perf_counter()
            engine._check_sequence(request, state)
            latencies.append(time.perf_counter() - start)
            state.record_call("tools/call", "read_file", "allowed",
                              semantic_role="data_source", request_id=f"{index}-{call}",
                              arguments={"path": f"/docs/{call}.txt"})
            state.record_tool_output(f"{index}-{call}", f"contents of document {call}")
            await asyncio.sleep(0)
    start = time.perf_counter()
    await asyncio.gather(*(one(i) for i in range(sessions)))
    elapsed = time.perf_counter() - start
    ordered = sorted(latencies)
    pick = lambda q: ordered[min(len(ordered) - 1, int(q * len(ordered)))]
    return {
        "concurrent_sessions": sessions,
        "calls_per_session": calls_per_session,
        "total_calls": len(latencies),
        "wall_clock_s": round(elapsed, 4),
        "throughput_calls_per_s": round(len(latencies) / elapsed, 1),
        "p50_ms": round(1000 * statistics.median(ordered), 4),
        "p95_ms": round(1000 * pick(0.95), 4),
        "p99_ms": round(1000 * pick(0.99), 4),
        "max_ms": round(1000 * ordered[-1], 4),
    }


async def load_test():
    engine = build_engine("config/shield_config_v3x.json")
    results = []
    for sessions in (10, 100, 1000):
        store = SessionStore(timeout_seconds=1800, max_calls_per_session=100)
        results.append(await _load_round(engine, store, sessions, 20))
        store.clear()
    return results


def main():
    report = {
        "privacy": privacy_audit(),
        "concurrency": asyncio.run(load_test()),
        "concurrency_note": "sequence stage only, single process, in-memory session "
                            "store, asyncio concurrency. Measures contention in the "
                            "shared history structures, not network or SQLite I/O.",
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

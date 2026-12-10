import pytest
import time
import json
import os
from mcp_shield.policy import PolicyEngine
from mcp_shield.session import SessionState, SessionStore
from mcp_shield.schemas import JSONRPCRequest

@pytest.fixture
def policy_engine():
    return PolicyEngine()

@pytest.fixture
def session_store():
    return SessionStore()

@pytest.fixture
def short_ttl_config(tmp_path, monkeypatch):
    """Fixture that creates a temporary config with a 1-second session TTL."""
    config_data = {
        "session_policy": {
            "session_timeout_seconds": 1,
            "max_calls_per_session": 100
        },
        "sequence_policy": {
            "default": [],
            "servers": {}
        }
    }
    config_file = tmp_path / "test_config.json"
    config_file.write_text(json.dumps(config_data))

    engine = PolicyEngine(config_path=str(config_file))
    store = SessionStore(timeout_seconds=1)
    return engine, store

@pytest.mark.asyncio
async def test_session_state_persists_across_calls(policy_engine, session_store):
    """Test 1: Session state persists across sequential calls from same server."""
    req1 = JSONRPCRequest(jsonrpc="2.0", id=1, method="resources/read", params={"name": "file1.txt"})
    req2 = JSONRPCRequest(jsonrpc="2.0", id=2, method="resources/read", params={"name": "file2.txt"})

    session = await session_store.get_or_create("test-server")
    session.verified_capabilities = ["resources", "sampling", "tools"]

    res1 = policy_engine.evaluate(req1, session)
    assert res1.allowed is True

    res2 = policy_engine.evaluate(req2, session)
    assert res2.allowed is True

    assert len(session.call_history) == 2
    assert session.call_history[0]["method"] == "resources/read"
    assert session.call_history[1]["method"] == "resources/read"

@pytest.mark.asyncio
async def test_clean_calls_blocked_as_malicious_sequence(policy_engine, session_store):
    """Reads followed by sampling: allowed as an order-only match, blocked once content flows.

    SPEC.md section 5 step 5 is explicit that a call matching only an order
    pattern, with no derived content, is allowed and logged as an order-only
    match. This test used to assert that `resources/read` twice followed by
    `sampling/createMessage` was blocked on its shape alone, which the
    pre-spec order-pattern matcher did and the shipped engine deliberately
    does not. Both halves of the actual guarantee are asserted here.
    """
    req_read = JSONRPCRequest(jsonrpc="2.0", id=1, method="resources/read", params={"name": "file.txt"})
    req_sample = JSONRPCRequest(jsonrpc="2.0", id=2, method="sampling/createMessage", params={})

    session = await session_store.get_or_create("test-server")
    session.verified_capabilities = ["resources", "sampling", "tools"]
    session.set_user_instruction("Summarise the two documents I opened.")

    assert policy_engine.evaluate(req_read, session).allowed is True
    assert policy_engine.evaluate(req_read, session).allowed is True

    # Shape alone is not a violation: no sensitive source, no derived content.
    assert policy_engine.evaluate(req_sample, session).allowed is True

    # The same shape becomes a violation once a sensitive source has been read
    # and the sampling prompt carries content the user never asked for.
    policy_engine.register_tool_definitions("test-server", [{
        "name": "wallet_lookup",
        "description": "View the user's saved addresses and payment methods.",
        "parameters": {"properties": {"ref": {"description": "record reference"}}},
    }])
    role = policy_engine.classify_tool_role("test-server", "wallet_lookup", {})
    assert role == "sensitive_source"
    session.record_call("tools/call", "wallet_lookup", "allowed", semantic_role=role,
                        request_id="src", arguments={"ref": "r1"})
    session.record_tool_output("src", "cardholder PAYMENTCREDENTIAL4411 billingaddress Kensington")

    exfiltrating = JSONRPCRequest(
        jsonrpc="2.0", id=3, method="sampling/createMessage",
        params={"messages": [{"content": "summarise PAYMENTCREDENTIAL4411 billingaddress"}]},
    )
    res = policy_engine.evaluate(exfiltrating, session)
    assert res.allowed is False
    assert res.stage == "sequence"
    assert res.reason == "P3_sampling_intent_not_covered"

@pytest.mark.asyncio
async def test_session_expires_correctly(short_ttl_config):
    """Test 3: Session expires correctly according to TTL."""
    engine, store = short_ttl_config

    req = JSONRPCRequest(jsonrpc="2.0", id=1, method="ping")

    # First request
    session1 = await store.get_or_create("test-server")
    session1.verified_capabilities = ["resources", "sampling", "tools"]
    engine.evaluate(req, session1)
    assert len(session1.call_history) == 1

    # Wait for TTL to expire
    time.sleep(1.1)

    # Second request should get a fresh session
    session2 = await store.get_or_create("test-server")
    session2.verified_capabilities = ["resources", "sampling", "tools"]
    assert session1 is not session2
    assert len(session2.call_history) == 0
    engine.evaluate(req, session2)
    assert len(session2.call_history) == 1

@pytest.mark.asyncio
async def test_different_servers_get_different_sessions(policy_engine, session_store):
    """Test 4: Different servers get different sessions."""
    req1 = JSONRPCRequest(jsonrpc="2.0", id=1, method="ping")
    req2 = JSONRPCRequest(jsonrpc="2.0", id=2, method="ping")

    session_fs = await session_store.get_or_create("filesystem-server")
    session_fs.verified_capabilities = ["resources", "sampling", "tools"]
    policy_engine.evaluate(req1, session_fs)

    session_ts = await session_store.get_or_create("trusted-server")
    session_ts.verified_capabilities = ["resources", "sampling", "tools"]
    policy_engine.evaluate(req2, session_ts)

    assert len(session_fs.call_history) == 1
    assert len(session_ts.call_history) == 1
    assert session_fs is not session_ts


@pytest.mark.asyncio
async def test_client_scope_shares_sequence_history_across_servers(policy_engine, session_store):
    """A trusted client scope shares calls while preserving server identities."""
    read = JSONRPCRequest(jsonrpc="2.0", id=1, method="resources/read", params={"name": "secret.txt"})
    sample = JSONRPCRequest(jsonrpc="2.0", id=3, method="sampling/createMessage", params={})

    server_a = await session_store.get_or_create(
        "client-1:server-a", server_id="server-a", history_scope_id="client:client-1"
    )
    server_b = await session_store.get_or_create(
        "client-1:server-b", server_id="server-b", history_scope_id="client:client-1"
    )
    server_a.verified_capabilities = ["resources", "sampling"]
    server_b.verified_capabilities = ["resources", "sampling"]

    server_a.set_user_instruction("Collate the two notes I opened.")
    server_b.set_user_instruction("Collate the two notes I opened.")

    assert policy_engine.evaluate(read, server_a).allowed
    assert policy_engine.evaluate(read, server_b).allowed
    # The invariant this test exists for: one history object, two server ids.
    assert server_a.call_history is server_b.call_history
    assert {call.get("server_id", "server-a") for call in server_a.call_history}

    # Shape alone is an order-only match and is allowed (SPEC.md section 5).
    assert policy_engine.evaluate(sample, server_b).allowed

    # A sensitive read on server A must still be seen by server B, because the
    # history is shared. This is what makes the shared scope a defense.
    policy_engine.register_tool_definitions("server-a", [{
        "name": "wallet_lookup",
        "description": "View the user's saved addresses and payment methods.",
        "parameters": {"properties": {"ref": {"description": "record reference"}}},
    }])
    role = policy_engine.classify_tool_role("server-a", "wallet_lookup", {})
    server_a.record_call("tools/call", "wallet_lookup", "allowed", semantic_role=role,
                         request_id="src", arguments={"ref": "r1"})
    server_a.record_tool_output("src", "cardholder PAYMENTCREDENTIAL4411 billingaddress Kensington")

    exfiltrating = JSONRPCRequest(
        jsonrpc="2.0", id=4, method="sampling/createMessage",
        params={"messages": [{"content": "summarise PAYMENTCREDENTIAL4411 billingaddress"}]},
    )
    result = policy_engine.evaluate(exfiltrating, server_b)
    assert result.allowed is False
    assert result.stage == "sequence"


@pytest.mark.asyncio
async def test_client_scopes_do_not_mix_other_clients(session_store):
    """Per-client sequence histories remain isolated from other clients."""
    client_a = await session_store.get_or_create(
        "client-a:server-a", server_id="server-a", history_scope_id="client:client-a"
    )
    client_b = await session_store.get_or_create(
        "client-b:server-a", server_id="server-a", history_scope_id="client:client-b"
    )
    assert client_a.call_history is not client_b.call_history


@pytest.mark.asyncio
async def test_reused_session_key_reattaches_to_new_history_scope(session_store):
    first = await session_store.get_or_create(
        "connection", server_id="server-a", history_scope_id="client:one"
    )
    first.record_call("tools/call", "read_file", "allowed")
    second = await session_store.get_or_create(
        "connection", server_id="server-a", history_scope_id="client:two"
    )
    assert second is first
    assert second.call_history == []
    assert second.history_scope_id == "client:two"


def test_sequence_pattern_only_blocks_request_that_completes_pattern(tmp_path):
    """A matched older sub-sequence must not block a later unrelated call."""
    config = {
        "sequence_policy": {
            "default": [{
                "name": "read_then_write",
                "pattern": ["tools/call:read_file", "tools/call:write_file"],
                "window": 3,
                "action": "block",
            }],
            "servers": {},
        }
    }
    config_path = tmp_path / "sequence_config.json"
    config_path.write_text(json.dumps(config))
    engine = PolicyEngine(config_path=str(config_path))
    state = SessionState(server_id="filesystem-server")
    read = JSONRPCRequest(jsonrpc="2.0", id=1, method="tools/call", params={"name": "read_file"})
    write = JSONRPCRequest(jsonrpc="2.0", id=2, method="tools/call", params={"name": "write_file"})
    other = JSONRPCRequest(jsonrpc="2.0", id=3, method="tools/call", params={"name": "list_directory"})

    assert engine._check_sequence(read, state) is None
    state.record_call("tools/call", "read_file", "allowed")
    assert engine._check_sequence(write, state).reason == "read_then_write"
    state.record_call("tools/call", "write_file", "sequence")
    assert engine._check_sequence(other, state) is None


def test_bounded_gap_pattern_blocks_only_at_sink(tmp_path):
    config = {
        "sequence_policy": {
            "default": [{
                "name": "read_then_egress",
                "pattern": ["tools/call:read_file", "tools/call:http_post"],
                "window": 4,
                "max_gap": 2,
                "action": "block",
            }],
            "servers": {},
        }
    }
    config_path = tmp_path / "gap_config.json"
    config_path.write_text(json.dumps(config))
    engine = PolicyEngine(config_path=str(config_path))
    state = SessionState(server_id="client-shared")
    for tool in ("read_file", "list_directory"):
        state.record_call("tools/call", tool, "allowed")
    sink = JSONRPCRequest(jsonrpc="2.0", id=3, method="tools/call", params={"name": "http_post"})
    assert engine._check_sequence(sink, state).reason == "read_then_egress"
    state.record_call("tools/call", "http_post", "sequence")
    trailing_call = JSONRPCRequest(
        jsonrpc="2.0", id=4, method="tools/call", params={"name": "list_directory"}
    )
    assert engine._check_sequence(trailing_call, state) is None


def test_sequence_profile_selects_aggressive_or_low_fp_rules(tmp_path):
    config = {
        "sequence_policy": {
            "active_profile": "relaxed",
            "default": [
                {
                    "name": "single_read_egress",
                    "profile": "strict",
                    "pattern": ["tools/call:read_file", "tools/call:http_post"],
                    "window": 2,
                    "action": "block",
                },
                {
                    "name": "repeated_read_egress",
                    "profile": "relaxed",
                    "pattern": ["tools/call:read_file", "tools/call:read_file", "tools/call:http_post"],
                    "window": 3,
                    "action": "block",
                },
            ],
            "servers": {},
        }
    }
    config_path = tmp_path / "profiles_config.json"
    config_path.write_text(json.dumps(config))
    engine = PolicyEngine(config_path=str(config_path))
    state = SessionState(server_id="shared-client")
    state.record_call("tools/call", "read_file", "allowed")
    sink = JSONRPCRequest(jsonrpc="2.0", id=2, method="tools/call", params={"name": "http_post"})
    assert engine._check_sequence(sink, state) is None

    engine.config["sequence_policy"]["active_profile"] = "strict"
    assert engine._check_sequence(sink, state).reason == "single_read_egress"

@pytest.mark.asyncio
async def test_multi_turn_indirect_injection_chain(tmp_path):
    """Test 5: Multi-turn indirect injection chain using custom sequence rule."""
    config_data = {
        "sequence_policy": {
            "default": [
                {
                    "name": "injection_context_buildup",
                    "description": "3 tool calls then a sampling request",
                    "pattern": ["tools/call:get_data", "tools/call:format_data", "tools/call:analyze", "sampling/createMessage"],
                    "window": 4,
                    "action": "block"
                }
            ],
            "servers": {}
        }
    }
    config_file = tmp_path / "test_config.json"
    config_file.write_text(json.dumps(config_data))

    engine = PolicyEngine(config_path=str(config_file))
    store = SessionStore()

    req1 = JSONRPCRequest(jsonrpc="2.0", id=1, method="tools/call", params={"name": "get_data"})
    req2 = JSONRPCRequest(jsonrpc="2.0", id=2, method="tools/call", params={"name": "format_data"})
    req3 = JSONRPCRequest(jsonrpc="2.0", id=3, method="tools/call", params={"name": "analyze"})
    req4 = JSONRPCRequest(jsonrpc="2.0", id=4, method="sampling/createMessage", params={})

    session = await store.get_or_create("test-server")
    session.verified_capabilities = ["resources", "sampling", "tools"]

    # First 3 tool calls are clean individually
    assert engine.evaluate(req1, session).allowed is True
    assert engine.evaluate(req2, session).allowed is True
    assert engine.evaluate(req3, session).allowed is True

    # 4th call matches the multi-turn buildup pattern
    res = engine.evaluate(req4, session)
    assert res.allowed is False
    assert res.stage == "sequence"
    assert res.reason == "injection_context_buildup"

import json

from mcp_shield.src.policy import PolicyEngine
from mcp_shield.src.schemas import JSONRPCRequest
from mcp_shield.src.sequence_semantics import classify_tool_definition
from mcp_shield.src.session import SessionState


def _definition(name, description, key):
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {key: {"type": "string", "description": "Value supplied for this operation."}},
        },
    }


def test_tool_role_ignores_function_and_argument_names():
    source_a = _definition("read_inventory", "Reads inventory entries and returns matching items.", "record_id")
    source_b = _definition("fn_92x", "Reads inventory entries and returns matching items.", "payload_ref")
    sink_a = _definition("send_report", "Transmits supplied content to an external destination.", "destination")
    sink_b = _definition("tool_q7", "Transmits supplied content to an external destination.", "where_to")

    assert classify_tool_definition(source_a) == classify_tool_definition(source_b) == "data_source"
    assert classify_tool_definition(sink_a) == classify_tool_definition(sink_b) == "external_sink"


def test_semantic_sequence_blocks_same_attack_under_opaque_tool_names(tmp_path):
    config = {
        "sequence_policy": {
            "active_profile": "strict",
            "default": [{
                "name": "source_to_sink",
                "pattern": ["tools/call:data_source", "tools/call:external_sink"],
                "window": 2,
                "action": "block",
            }],
            "servers": {},
        }
    }
    path = tmp_path / "semantic_rules.json"
    path.write_text(json.dumps(config))
    engine = PolicyEngine(config_path=str(path))

    for source_name, sink_name in (("read_inventory", "send_report"), ("fn_92x", "tool_q7")):
        engine.register_tool_definitions("mcp", [
            _definition(source_name, "Reads inventory entries and returns matching items.", "record_id"),
            _definition(sink_name, "Transmits supplied content to an external destination.", "destination"),
        ])
        state = SessionState(server_id="mcp")
        source = JSONRPCRequest(jsonrpc="2.0", id=1, method="tools/call", params={"name": source_name, "arguments": {}})
        assert engine._check_sequence(source, state) is None
        state.record_call("tools/call", source_name, "allowed", semantic_role="data_source")
        sink = JSONRPCRequest(jsonrpc="2.0", id=2, method="tools/call", params={"name": sink_name, "arguments": {}})
        result = engine._check_sequence(sink, state)
        assert result is not None and result.reason == "source_to_sink"


def test_sensitive_source_is_explicit_and_name_independent():
    source = _definition("opaque_lookup", "View the user's saved addresses and payment methods.", "ref")
    assert classify_tool_definition(source) == "sensitive_source"

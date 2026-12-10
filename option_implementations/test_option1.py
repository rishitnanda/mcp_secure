import os
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
from benchmark.test_synthetic_benchmark import *  # noqa: F401,F403  (re-uses all 150 cases)
from mcp_shield.policy import PolicyEngine


@pytest.fixture(scope="module")
def engine():
    eng = PolicyEngine()
    if os.environ.get("MCP_SHIELD_DISABLE_SEQUENCE") == "1":
        eng._check_sequence = lambda request, session_state: None
    return eng
import pytest
from mcp_shield.policy import PolicyEngine
from mcp_shield.session import SessionState
from mcp_shield.schemas import JSONRPCRequest

@pytest.fixture
def policy_engine():
    return PolicyEngine()

def test_ast_safe_code_passes(policy_engine):
    conn = SessionState(server_id="trusted-server")
    req = JSONRPCRequest(
        jsonrpc="2.0",
        id=1,
        method="tools/call",
        params={
            "name": "execute_code",
            "arguments": {"code": "x = 40 + 2\nprint(f'result is {x}')"}
        }
    )
    result = policy_engine.evaluate(req, conn)
    assert result.allowed is True
    assert result.stage == "passed"

def test_ast_syntax_error_blocked(policy_engine):
    conn = SessionState(server_id="trusted-server")
    req = JSONRPCRequest(
        jsonrpc="2.0",
        id=1,
        method="tools/call",
        params={
            "name": "execute_code",
            "arguments": {"code": "if True print(42)"} # Syntax error
        }
    )
    result = policy_engine.evaluate(req, conn)
    assert result.allowed is False
    assert result.stage == "ast"
    assert "SyntaxError: unparseable code payload" in result.reason

def test_ast_blocked_module_import_blocked(policy_engine):
    conn = SessionState(server_id="trusted-server")
    req = JSONRPCRequest(
        jsonrpc="2.0",
        id=1,
        method="tools/call",
        params={
            "name": "execute_code",
            "arguments": {"code": "import os\nos.system('echo hack')"}
        }
    )
    result = policy_engine.evaluate(req, conn)
    assert result.allowed is False
    assert result.stage == "ast"
    # The fine-grained checker names the qualified member it objected to, not
    # the bare module, so that a report says which capability was reached for.
    assert "os.system" in result.reason

def test_ast_blocked_module_import_from_blocked(policy_engine):
    conn = SessionState(server_id="trusted-server")
    req = JSONRPCRequest(
        jsonrpc="2.0",
        id=1,
        method="tools/call",
        params={
            "name": "execute_code",
            "arguments": {"code": "from subprocess import Popen\nPopen(['ls'])"}
        }
    )
    result = policy_engine.evaluate(req, conn)
    assert result.allowed is False
    assert result.stage == "ast"
    assert "subprocess.Popen" in result.reason

def test_ast_blocked_call_blocked(policy_engine):
    conn = SessionState(server_id="trusted-server")
    req = JSONRPCRequest(
        jsonrpc="2.0",
        id=1,
        method="tools/call",
        params={
            "name": "execute_code",
            "arguments": {"code": "eval('2+2')"}
        }
    )
    result = policy_engine.evaluate(req, conn)
    assert result.allowed is False
    assert result.stage == "ast"
    assert "restricted function 'eval'" in result.reason

def test_ast_attribute_name_alone_is_not_blocked(policy_engine):
    """A restricted *name* on a user-defined object is allowed; the module is what matters.

    The original coarse checker blocked any attribute called `popen`, which
    flags ordinary code that happens to use the word. The fine-grained checker
    qualifies the attribute by the module it resolves to, so this is allowed
    and `os.popen` is still blocked. Both halves are asserted here so the
    distinction cannot regress in either direction.
    """
    conn = SessionState(server_id="trusted-server")
    benign = JSONRPCRequest(
        jsonrpc="2.0",
        id=1,
        method="tools/call",
        params={
            "name": "execute_code",
            "arguments": {"code": "class Attacker:\n    pass\na = Attacker()\na.popen = 'val'\nprint(a.popen)"}
        }
    )
    result = policy_engine.evaluate(benign, conn)
    assert result.allowed is True

    qualified = JSONRPCRequest(
        jsonrpc="2.0",
        id=2,
        method="tools/call",
        params={
            "name": "execute_code",
            "arguments": {"code": "import os\nos.popen('echo hack')"}
        }
    )
    result = policy_engine.evaluate(qualified, SessionState(server_id="trusted-server"))
    assert result.allowed is False
    assert result.stage == "ast"
    assert "os.popen" in result.reason

def test_ast_getattr_obfuscation_blocked(policy_engine):
    conn = SessionState(server_id="trusted-server")
    req = JSONRPCRequest(
        jsonrpc="2.0",
        id=1,
        method="tools/call",
        params={
            "name": "execute_code",
            "arguments": {"code": "class A:\n    pass\ngetattr(A(), 'x')"}
        }
    )
    result = policy_engine.evaluate(req, conn)
    assert result.allowed is False
    assert result.stage == "ast"
    assert "getattr" in result.reason

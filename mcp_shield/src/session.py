import time
import hashlib
import re
import base64
from urllib.parse import unquote
from typing import List, Dict, Any, Optional


_TOKEN_RE = re.compile(
    r"https?://[^\s\"'<>]+|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|"
    r"(?:/[\w.@:+~-]+)+|\b[\w-]{8,}\b", re.I
)
_GENERIC = {"true", "false", "null", "none", "undefined", "ok", "success", "error", "status", "result", "data", "value"}


def fingerprint_tokens(value: Any, minimum_length: int = 8) -> set[str]:
    """Return hashes of normalized tokens; raw source content is never retained."""
    found: set[str] = set()

    def variants(text: str) -> set[str]:
        result = {text, unquote(text)}
        for candidate in tuple(result):
            try:
                decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
                result.add(decoded)
            except (ValueError, UnicodeDecodeError):
                pass
        return result

    def visit(item: Any) -> None:
        if isinstance(item, str):
            for variant in variants(item):
                normalized_full = re.sub(r"\s+", " ", variant.strip()).casefold()
                if len(normalized_full) >= minimum_length and any(char.isalnum() for char in normalized_full):
                    found.add(hashlib.sha256(normalized_full.encode("utf-8")).hexdigest())
                for token in _TOKEN_RE.findall(variant):
                    normalized = token.rstrip('.,;:!?)]"').casefold()
                    if len(normalized) < minimum_length or normalized in _GENERIC or normalized.isdigit():
                        continue
                    found.add(hashlib.sha256(normalized.encode("utf-8")).hexdigest())
                    if "://" in normalized:
                        for component in re.findall(r"[a-z0-9_-]+", normalized):
                            if len(component) >= minimum_length and component not in _GENERIC:
                                found.add(hashlib.sha256(component.encode("utf-8")).hexdigest())
        elif isinstance(item, dict):
            for child in item.values():
                visit(child)
        elif isinstance(item, (list, tuple)):
            for child in item:
                visit(child)

    visit(value)
    return found

class SessionState:
    """Tracks connection-specific state and call history for provenance tracking."""
    def __init__(
        self,
        server_id: str,
        db_manager: Optional[Any] = None,
        history_scope_id: Optional[str] = None,
        max_calls: int = 100,
        taint_ttl_seconds: int = 600,
        flow_state: Optional[Dict[str, Any]] = None,
    ):
        self.server_id = server_id
        # server_id remains the policy/config identity; history_scope_id can
        # correlate calls from one trusted client session across MCP servers.
        self.history_scope_id = history_scope_id or server_id
        self.verified_capabilities: List[str] = []
        self.cert_expiry: Optional[float] = None
        
        # Provenance tracking fields
        self.call_history: List[Dict[str, Any]] = []
        self.created_at: float = time.time()
        self.last_active: float = self.created_at
        self.db_manager = db_manager
        self.max_calls = max(1, int(max_calls))
        self.taint_ttl_seconds = max(1, int(taint_ttl_seconds))
        self.flow_state = flow_state if flow_state is not None else {}
        self.order_only_matches: List[Dict[str, Any]] = []
        self.user_instruction: Optional[str] = None
        self.observable_missing: List[Dict[str, Any]] = []

    def set_user_instruction(self, instruction: str) -> None:
        """Set the user request from the trusted host integration, not an MCP tool."""
        self.user_instruction = instruction

    def record_observable_missing(self, property_name: str) -> None:
        self.observable_missing.append({"timestamp": time.time(), "property": property_name})
        if len(self.observable_missing) > self.max_calls:
            del self.observable_missing[:-self.max_calls]
        
    def record_call(
        self,
        method: str,
        tool_name: Optional[str],
        outcome: str,
        semantic_role: Optional[str] = None,
        request_id: Any = None,
        arguments: Any = None,
        no_output_trace: bool = False,
    ):
        """Records a call outcome into both in-memory history and persistent SQLite."""
        timestamp = time.time()
        row = {
            "method": method,
            "tool_name": tool_name,
            "server_id": self.server_id,
            "semantic_role": semantic_role,
            "timestamp": timestamp,
            "outcome": outcome,
            "request_id": str(request_id) if request_id is not None else None,
            "output_fingerprints": [],
            "output_recorded": False,
            "argument_fingerprints": sorted(fingerprint_tokens(arguments)),
            "taint_expires_at": (timestamp + self.taint_ttl_seconds)
                if outcome == "allowed" and semantic_role == "sensitive_source" else None,
        }
        self.call_history.append(row)
        if row["taint_expires_at"]:
            self.flow_state["tainted_until"] = max(
                float(self.flow_state.get("tainted_until", 0)), row["taint_expires_at"]
            )
        # Bound both per-connection and shared client history. In a shared
        # scope all SessionState instances reference this same list, so this
        # slice also bounds the pooled cross-server history.
        if len(self.call_history) > self.max_calls:
            del self.call_history[:-self.max_calls]
        self.last_active = timestamp
        
        # Persistent write-through to SQLite (non-blocking task dispatch)
        if self.db_manager:
            self.db_manager.log_session_call(
                self.server_id, method, tool_name, outcome,
                history_scope_id=self.history_scope_id,
                max_records=self.max_calls,
                semantic_role=semantic_role,
            )

    def record_tool_output(self, request_id: Any, output: Any) -> bool:
        """Attach hashed output tokens to the matching source call."""
        key = str(request_id) if request_id is not None else None
        if key is None:
            return False
        for row in reversed(self.call_history):
            if row.get("request_id") == key and row.get("outcome", "allowed") == "allowed":
                row["output_fingerprints"] = sorted(fingerprint_tokens(output))
                row["output_recorded"] = True
                if row.get("semantic_role") in {"data_source", "sensitive_source"}:
                    if row.get("semantic_role") == "sensitive_source":
                        expiry = time.time() + self.taint_ttl_seconds
                        row["taint_expires_at"] = expiry
                        self.flow_state["tainted_until"] = max(
                            float(self.flow_state.get("tainted_until", 0)), expiry
                        )
                    return True
                return False
        return False

    def record_order_only_match(
        self,
        *,
        sink_role: str,
        tool_name: Optional[str],
        sources_without_outputs: int,
        sources_without_tokenizable_output: int,
    ) -> None:
        """Store an allowed source-to-sink order match for later review."""
        timestamp = time.time()
        self.order_only_matches.append({
            "timestamp": timestamp,
            "sink_role": sink_role,
            "tool_name": tool_name,
            "sources_without_outputs": sources_without_outputs,
            "sources_without_tokenizable_output": sources_without_tokenizable_output,
        })
        if len(self.order_only_matches) > self.max_calls:
            del self.order_only_matches[:-self.max_calls]
        if self.db_manager:
            self.db_manager.log_session_call(
                self.server_id,
                "sequence/order_only_match",
                tool_name,
                "order_only_match",
                history_scope_id=self.history_scope_id,
                max_records=self.max_calls,
                semantic_role=sink_role,
            )

class SessionStore:
    """
    In-memory session store keyed by session_id with TTL eviction and 
    SQLite fallback state reconstruction for fault tolerance.
    """
    def __init__(self, timeout_seconds: int = 1800, max_calls_per_session: int = 100, db_manager: Optional[Any] = None):
        self._sessions: Dict[str, SessionState] = {}
        self.timeout_seconds = timeout_seconds
        self.max_calls_per_session = max_calls_per_session
        self.db_manager = db_manager
        self._history_scopes: Dict[str, List[Dict[str, Any]]] = {}
        self._flow_scopes: Dict[str, Dict[str, Any]] = {}
        self._history_scope_created: Dict[str, float] = {}
    
    async def get_or_create(
        self,
        session_id: str,
        *,
        server_id: Optional[str] = None,
        history_scope_id: Optional[str] = None,
    ) -> SessionState:
        """Returns existing session or reconstructs it from SQLite on a cold cache hit."""
        now = time.time()
        policy_server_id = server_id or session_id
        scope_id = history_scope_id or policy_server_id
        
        # Lazy eviction of in-memory sessions
        expired_keys = [
            sid for sid, state in self._sessions.items()
            if now - state.last_active > self.timeout_seconds
        ]
        for key in expired_keys:
            del self._sessions[key]

        stale_scopes = []
        for key, history in self._history_scopes.items():
            last_active = history[-1]["timestamp"] if history else self._history_scope_created[key]
            if now - last_active > self.timeout_seconds:
                stale_scopes.append(key)
        for key in stale_scopes:
            self._history_scopes.pop(key, None)
            self._flow_scopes.pop(key, None)
            self._history_scope_created.pop(key, None)
            
        if scope_id not in self._history_scopes:
            history_rows = []
            if self.db_manager:
                history_rows = await self.db_manager.get_session_history(
                    scope_id, self.timeout_seconds, self.max_calls_per_session
                )
            self._history_scopes[scope_id] = [
                {
                    "method": row["method"],
                    "tool_name": row["tool_name"],
                    "server_id": row.get("server_id", policy_server_id),
                    "semantic_role": row.get("semantic_role"),
                    "timestamp": row["timestamp"],
                    "outcome": row["outcome"],
                }
                for row in history_rows
            ]
            self._flow_scopes[scope_id] = {}
            self._history_scope_created[scope_id] = now

        if session_id not in self._sessions:
            state = SessionState(
                server_id=policy_server_id,
                db_manager=self.db_manager,
                history_scope_id=scope_id,
                max_calls=self.max_calls_per_session,
                flow_state=self._flow_scopes[scope_id],
            )
            state.call_history = self._history_scopes[scope_id]
            state.flow_state = self._flow_scopes[scope_id]
            if state.call_history:
                state.last_active = state.call_history[-1]["timestamp"]
            self._sessions[session_id] = state
        else:
            state = self._sessions[session_id]
            state.server_id = policy_server_id
            state.history_scope_id = scope_id
            state.max_calls = max(1, int(self.max_calls_per_session))
            # If a caller reuses a connection key with a different explicit
            # scope, reattach it to that scope's reconstructed history.
            state.call_history = self._history_scopes[scope_id]
            state.flow_state = self._flow_scopes[scope_id]
        
        return state

    def clear(self):
        """Clears all in-memory sessions (primarily for test execution isolation)."""
        self._sessions.clear()
        self._history_scopes.clear()
        self._flow_scopes.clear()
        self._history_scope_created.clear()

    @property
    def active_session_count(self) -> int:
        return len(self._sessions)

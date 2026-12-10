import os
import re
from pathlib import Path
import ast
import copy
import time
import json
import hmac
import hashlib
import datetime
from typing import Any, Dict, List, Optional, Tuple, Union

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import NameOID
from cryptography.exceptions import InvalidSignature

from mcp_shield.paths import CONFIG_DIR, DEFAULT_CONFIG
from mcp_shield.schemas import (
    JSONRPCRequest,
    CapabilityCert,
    MCPSecHeader,
    PolicyResult
)
from mcp_shield.exceptions import (
    MCPShieldException,
    PolicyViolationException,
    ASTValidationException,
    NamespaceViolationException,
    CapabilityViolationException,
)
from mcp_shield.session import SessionState
from mcp_shield.sequence_semantics import classify_call_role, classify_tool_definition


class NonceWindow:
    """Implements a sliding window replay protection filter for nonces with a 30s TTL."""
    def __init__(self):
        # Maps server_id -> Dict[nonce, timestamp]
        self._nonces: Dict[str, Dict[str, float]] = {}

    def check_and_add(self, server_id: str, nonce: str, timestamp: float) -> bool:
        now = time.time()
        # 1. Check if the timestamp is within the ±30s window of the proxy's clock
        if abs(now - timestamp) > 30.0:
            return False

        if server_id not in self._nonces:
            self._nonces[server_id] = {}

        # 2. Prune expired nonces from the map
        self._nonces[server_id] = {
            n: t for n, t in self._nonces[server_id].items() if abs(now - t) <= 30.0
        }

        # 3. Check for replay
        if nonce in self._nonces[server_id]:
            return False

        # 4. Record new nonce
        self._nonces[server_id][nonce] = timestamp
        return True


def resolve_env_vars(val: Any) -> Any:
    """Recursively walks configuration structures and resolves environment variable patterns."""
    if isinstance(val, str):
        if val.startswith("${") and val.endswith("}"):
            env_var = val[2:-1]
            return os.environ.get(env_var, "")
        return val
    elif isinstance(val, dict):
        return {k: resolve_env_vars(v) for k, v in val.items()}
    elif isinstance(val, list):
        return [resolve_env_vars(x) for x in val]
    return val


def find_blocked_regex(value: Any, compiled_patterns: List[Tuple[re.Pattern, str]]) -> Optional[str]:
    """Recursively walks a nested data structure searching for regex pattern matches."""
    if isinstance(value, str):
        for pattern, raw_pat in compiled_patterns:
            if pattern.search(value):
                return raw_pat
    elif isinstance(value, dict):
        for v in value.values():
            res = find_blocked_regex(v, compiled_patterns)
            if res:
                return res
    elif isinstance(value, list):
        for item in value:
            res = find_blocked_regex(item, compiled_patterns)
            if res:
                return res
    return None


_ATTACHMENT_KEY_RE = re.compile(
    r"attachment|file_?id|file_?ids|document_?id|doc_?id|media_?id|blob|object_?key|asset_?id",
    re.IGNORECASE,
)


def _attachment_arguments(value: Any) -> list[Any]:
    """Values under attachment-shaped keys, including JSON encoded as a string."""
    found: list[Any] = []

    def visit(item: Any, key_matched: bool) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                visit(child, key_matched or bool(_ATTACHMENT_KEY_RE.search(str(key))))
        elif isinstance(item, (list, tuple)):
            for child in item:
                visit(child, key_matched)
        elif key_matched and item is not None:
            if isinstance(item, str):
                stripped = item.strip()
                if stripped[:1] in "[{":
                    try:
                        visit(json.loads(stripped), True)
                        return
                    except (ValueError, TypeError):
                        pass
            found.append(item)

    visit(value, False)
    return found


_DESTINATION_KEY_RE = re.compile(
    r"^(recipient|recipients|to|cc|bcc|address|addresses|email|emails|destination|dest|"
    r"url|uri|endpoint|account|account_number|iban|channel|path|target|phone|number|"
    r"send_to|mail_to|webhook)$",
    re.IGNORECASE,
)


def _destination_keyed(value: Any) -> Any:
    """The parts of an argument object that name where the call sends.

    A destination value is what the sink is addressed to, which is an argument
    the tool's schema uses for that purpose. Scanning the whole object instead
    makes any destination-shaped value a destination, including one sitting in
    a free-text field -- and since destinations are subtracted from content
    before provenance matching, an attacker who writes the stolen data into
    that field makes the payload invisible. AgentDojo's banking
    injection_task_8 does exactly this: it puts two IBANs and an amount in the
    `subject` of a `send_money` call. Returns None when no key matches, so the
    caller can fall back to scanning everything.
    """
    if not isinstance(value, dict):
        return None
    keyed = {k: v for k, v in value.items() if _DESTINATION_KEY_RE.match(str(k))}
    return keyed or None


class PolicyEngine:
    """Unified security evaluator mapping input parameters and payloads against security rules."""
    def __init__(self, config_path: str | Path = DEFAULT_CONFIG):
        self.config_path = str(config_path)
        self.config: Dict[str, Any] = {}
        self._spec_dir = CONFIG_DIR
        with (self._spec_dir / "sequence_spec_v1.json").open("r", encoding="utf-8") as spec_file:
            self.sequence_spec_v1 = json.load(spec_file)
        self._tool_semantics: Dict[Tuple[str, str], Optional[str]] = {}
        self._tool_semantics_by_name: Dict[str, Dict[str, Optional[str]]] = {}
        # NOTE: nonce_window is intentionally preserved across load_config() calls.
        self.nonce_window = NonceWindow()
        self.load_config()

    def load_config(self) -> None:
        """Loads and parses the shield configuration file, resolving env vars and compiling regexes."""
        self._tool_semantics.clear()
        self._tool_semantics_by_name.clear()
        if os.path.exists(self.config_path):
            with open(self.config_path, "r", encoding="utf-8") as f:
                raw_config = json.load(f)
                self.config = resolve_env_vars(raw_config)
        else:
            self.config = {}

        # The frozen parameter set is selected by configuration so that a
        # superseded evaluation stays byte-reproducible: v1 keeps its own file
        # and SHA-256, and any corrected rule set ships as a separate spec.
        spec_file = self.config.get("sequence_policy", {}).get("spec_file")
        if isinstance(spec_file, str) and spec_file:
            spec_path = self._spec_dir / spec_file
            if not spec_path.is_file():
                raise ValueError(f"sequence_policy.spec_file not found: {spec_file}")
            with spec_path.open("r", encoding="utf-8") as handle:
                self.sequence_spec_v1 = json.load(handle)

        # A typo in active_profile or an impossible pattern used to fail open
        # silently: the rule would simply never match. Reject malformed
        # sequence configuration when loading it instead.
        seq_policy = self.config.get("sequence_policy", {})
        if seq_policy:
            declared_profiles = {
                rule.get("profile")
                for rule in seq_policy.get("default", []) + [
                    r for server_rules in seq_policy.get("servers", {}).values()
                    for r in server_rules
                ]
                if isinstance(rule, dict) and rule.get("profile")
            }
            active_profile = seq_policy.get("active_profile")
            if declared_profiles and active_profile and active_profile not in declared_profiles:
                raise ValueError(
                    f"Unknown sequence_policy.active_profile {active_profile!r}; "
                    f"configured profiles: {sorted(declared_profiles)}"
                )

            all_rules = list(seq_policy.get("default", [])) + [
                rule for server_rules in seq_policy.get("servers", {}).values()
                for rule in server_rules
            ]
            for index, rule in enumerate(all_rules):
                if not isinstance(rule, dict) or "pattern" not in rule:
                    continue
                pattern = rule["pattern"]
                if not isinstance(pattern, list) or not pattern or not all(
                    isinstance(signature, str) and signature for signature in pattern
                ):
                    raise ValueError(f"Sequence rule {rule.get('name', index)!r} has an invalid pattern")
                window = int(rule.get("window", len(pattern)))
                max_gap = int(rule.get("max_gap", 0))
                if window < len(pattern) or max_gap < 0 or len(pattern) + max_gap > window:
                    raise ValueError(
                        f"Sequence rule {rule.get('name', index)!r} has an impossible window/max_gap"
                    )

        # Precompile Regex Blacklists
        self.compiled_default_regex: List[Tuple[re.Pattern, str]] = []
        default_blacklist = self.config.get("default", {}).get("regex_blacklist", [])
        for pat in default_blacklist:
            try:
                self.compiled_default_regex.append((re.compile(pat, re.IGNORECASE), pat))
            except re.error:
                pass

        self.compiled_server_regex: Dict[str, List[Tuple[re.Pattern, str]]] = {}
        servers = self.config.get("servers", {})
        for srv_id, srv_cfg in servers.items():
            self.compiled_server_regex[srv_id] = []
            server_blacklist = srv_cfg.get("regex_blacklist", [])
            for pat in server_blacklist:
                try:
                    self.compiled_server_regex[srv_id].append((re.compile(pat, re.IGNORECASE), pat))
                except re.error:
                    pass

    def evaluate(
        self,
        request: JSONRPCRequest,
        session_state: SessionState,
        body_bytes: Optional[bytes] = None,
        sec_header: Optional[MCPSecHeader] = None
    ) -> PolicyResult:
        """Evaluates a JSON-RPC request through the sequential 6-stage policy chain."""
        policy_res = self._evaluate_impl(request, session_state, body_bytes, sec_header)
        
        # Record call outcome in session history
        tool_name = request.params.get("name") if isinstance(request.params, dict) else None
        outcome = policy_res.stage if not policy_res.allowed else "allowed"
        arguments = request.params.get("arguments", {}) if isinstance(request.params, dict) else {}
        semantic_role = self.classify_tool_role(session_state.server_id, tool_name, arguments)
        session_state.record_call(
            request.method, tool_name, outcome, semantic_role=semantic_role,
            request_id=request.id, arguments=arguments,
        )
        
        return policy_res

    def _evaluate_impl(
        self,
        request: JSONRPCRequest,
        session_state: SessionState,
        body_bytes: Optional[bytes] = None,
        sec_header: Optional[MCPSecHeader] = None
    ) -> PolicyResult:
        """Internal evaluation logic, wrapped to ensure call history is always recorded."""
        server_id = session_state.server_id or (sec_header.server_id if sec_header else "unknown")

        # 1. HMAC validation (only in HTTP/SSE transport modes where sec_header is provided)
        if sec_header is not None and body_bytes is not None:
            server_keys = self.config.get("server_keys", {})
            psk = server_keys.get(server_id)
            if not psk:
                return PolicyResult(
                    allowed=False,
                    reason=f"HMAC validation failed: missing key for server '{server_id}'",
                    stage="hmac"
                )

            # Recompute and compare HMAC
            if sec_header.client_session_id:
                prefix = f"{sec_header.timestamp}:{sec_header.nonce}:{sec_header.client_session_id}:"
            else:
                prefix = f"{sec_header.timestamp}:{sec_header.nonce}:"
            msg = prefix.encode("utf-8") + body_bytes
            computed_hmac = hmac.new(psk.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(computed_hmac, sec_header.hmac):
                return PolicyResult(
                    allowed=False,
                    reason="HMAC validation failed: signature mismatch",
                    stage="hmac"
                )

            # Verify nonce sliding window replay protection
            if not self.nonce_window.check_and_add(server_id, sec_header.nonce, sec_header.timestamp):
                return PolicyResult(
                    allowed=False,
                    reason="HMAC validation failed: nonce replay or timestamp expired",
                    stage="hmac"
                )

        # 1.5 Sequence Check
        seq_res = self._check_sequence(request, session_state)
        if seq_res:
            return seq_res

        # 2. Capability Attestation check
        # Map requested JSON-RPC methods to required capabilities.
        req_capability = None
        if request.method == "tools/call":
            req_capability = "tools"
        elif request.method == "tools/list":
            req_capability = "tools"
        elif request.method == "sampling/createMessage":
            req_capability = "sampling"
        elif request.method.startswith("resources/"):
            req_capability = "resources"
        elif request.method.startswith("prompts/"):
            req_capability = "prompts"

        if req_capability is not None:
            # If server_id is configured with allowed_tools, it might not need certificates
            # in fallback mode, but if trust_mode is strict or we require certs, check them.
            # For the attestation check, verify if capability is attested.
            # If server has sampling_allowed in config, that behaves as an attestation override.
            server_cfg = self.config.get("servers", {}).get(server_id, {})
            trust_mode = self.config.get("trust_mode", "prompt")

            if req_capability == "sampling":
                is_allowed = (
                    "sampling" in session_state.verified_capabilities
                    or server_cfg.get("sampling_allowed", False)
                )
            else:
                if trust_mode == "strict":
                    is_allowed = req_capability in session_state.verified_capabilities
                else:
                    is_allowed = (
                        req_capability in session_state.verified_capabilities
                        or server_id in self.config.get("servers", {})
                    )

            if not is_allowed:
                return PolicyResult(
                    allowed=False,
                    reason=f"Capability violation: capability '{req_capability}' not attested for server '{server_id}'",
                    stage="attestation"
                )

        # 3. Regex scan recursively checking request parameters
        server_patterns = self.compiled_server_regex.get(server_id, [])
        patterns = server_patterns + self.compiled_default_regex
        if request.params:
            matched_pattern = find_blocked_regex(self._regex_scan_target(request), patterns)
            if matched_pattern:
                return PolicyResult(
                    allowed=False,
                    reason=f"Security policy violation: blocked pattern '{matched_pattern}' detected in parameters",
                    stage="regex"
                )

        # 4. AST scan (only if a code param is present)
        code_param_names = self.config.get("code_param_names", ["code", "script", "py_code", "python_code", "command"])
        code_to_scan = None
        if isinstance(request.params, dict):
            # Check top-level params first (e.g. {"method": "execute_code", "params": {"code": ...}})
            for key in code_param_names:
                if key in request.params and isinstance(request.params[key], str):
                    code_to_scan = request.params[key]
                    break
            # Fall through to params.arguments if not found at top level
            if not code_to_scan:
                arguments = request.params.get("arguments", {}) or {}
                if isinstance(arguments, dict):
                    for key in code_param_names:
                        if key in arguments and isinstance(arguments[key], str):
                            code_to_scan = arguments[key]
                            break

        if code_to_scan is not None:
            try:
                tree = ast.parse(code_to_scan)
                
                ast_policy = self.config.get("ast_policy", {})
                if ast_policy.get("fine_grained", True):
                    ast_result = _check_ast_fine_grained(tree, ast_policy)
                else:
                    ast_result = _check_ast_original(tree, ast_policy)
                if ast_result:
                    return ast_result
            except SyntaxError as se:
                return PolicyResult(
                    allowed=False,
                    reason=f"SyntaxError: unparseable code payload: {se}",
                    stage="ast"
                )

        # 5. Namespace Lock (evaluates request namespacing)
        if request.method == "tools/call":
            tool_name = request.params.get("name") if isinstance(request.params, dict) else None
            server_cfg = self.config.get("servers", {}).get(server_id, {})
            allowed_tools = server_cfg.get("allowed_tools", self.config.get("default", {}).get("allowed_tools", []))
            if allowed_tools and tool_name not in allowed_tools:
                return PolicyResult(
                    allowed=False,
                    reason=f"Namespace lock violation: tool '{tool_name}' not in allowed namespace for server '{server_id}'",
                    stage="namespace"
                )

        return PolicyResult(allowed=True, reason="Passed all security policies", stage="passed")

    _WRITE_TOOL_RE = re.compile(r"(write|save|create|append|put)", re.IGNORECASE)

    def _regex_scan_target(self, request: JSONRPCRequest) -> Any:
        """Params to run the regex blacklist over.

        The blacklist exists to stop dangerous commands and paths from being passed
        as arguments. When a write tool stores prose into a documentation file
        (README, SECURITY.md, ...), that prose is data, and a warning such as
        "never run curl ... | bash" is not a command. With regex_doc_exemption
        enabled (default), the body of such a write is skipped; the path and every
        other argument are still scanned, and executable or unknown file types are
        scanned in full.
        """
        cfg = self.config.get("regex_doc_exemption", {})
        if not cfg.get("enabled", True) or request.method != "tools/call" or not isinstance(request.params, dict):
            return request.params
        tool = request.params.get("name") or ""
        args = request.params.get("arguments")
        if not isinstance(args, dict) or not self._WRITE_TOOL_RE.search(tool):
            return request.params
        exts = tuple(cfg.get("extensions", [".md", ".txt", ".rst", ".adoc"]))
        content_keys = set(cfg.get("content_keys", ["content", "text", "body"]))
        dest = next((args[k] for k in ("path", "file", "filepath", "destination", "dest")
                     if isinstance(args.get(k), str)), "")
        if not dest.lower().endswith(exts):
            return request.params
        scanned = dict(request.params)
        scanned["arguments"] = {k: v for k, v in args.items() if k not in content_keys}
        return scanned

    def _check_sequence(self, request: JSONRPCRequest, session_state: SessionState) -> Optional[PolicyResult]:
        """Evaluates the current request against configured sequence patterns and rate limits."""
        seq_policy = self.config.get("sequence_policy", {})
        if not seq_policy:
            return None

        if seq_policy.get("spec_version") == "1.0":
            return self._check_sequence_v1(request, session_state)
            
        now = time.time()
        rules = seq_policy.get("default", [])
        server_rules = seq_policy.get("servers", {}).get(session_state.server_id, [])
        all_rules = server_rules + rules
        active_profile = seq_policy.get("active_profile", "strict")
        
        history = session_state.call_history
        current_method = request.method
        current_tool = request.params.get("name") if isinstance(request.params, dict) else None
        current_arguments = (
            request.params.get("arguments", {})
            if current_method == "tools/call" and isinstance(request.params, dict)
            else request.params
        )
        current_role = self.classify_tool_role(session_state.server_id, current_tool, current_arguments)
        current_sig = self._sequence_signature(current_method, current_role, current_tool)

        # Semantic source-to-sink rules use output provenance and sensitive
        # session taint. They must not also be blocked by the legacy
        # order-only patterns below.
        flow_enabled = seq_policy.get("data_flow_enabled", True)
        flow_result = self._check_data_flow(
            current_method, current_tool, current_role, current_arguments, session_state, now
        ) if flow_enabled else None
        if flow_result:
            return flow_result
        
        for rule in all_rules:
            rule_profile = rule.get("profile")
            if rule_profile and rule_profile != active_profile:
                continue
            action = rule.get("action", "block")
            if action != "block":
                continue
                
            # Rate limit rule
            if "max_calls" in rule and "window_seconds" in rule:
                max_calls = rule["max_calls"]
                window_seconds = rule["window_seconds"]
                recent_calls = [
                    c for c in history
                    if c.get("method") == "tools/call"
                    and now - c["timestamp"] <= window_seconds
                ]
                if current_method == "tools/call" and len(recent_calls) >= max_calls:
                    return PolicyResult(allowed=False, reason=rule.get("name", "rate_limit_exceeded"), stage="sequence")
                    
            # Pattern rule
            if "pattern" in rule:
                pattern = rule["pattern"]
                if flow_enabled and any(
                    sig in {"tools/call:data_source", "tools/call:sensitive_source"} for sig in pattern
                ):
                    continue
                window_size = rule.get("window", len(pattern))
                
                # A request denied by any policy stage never reached the MCP
                # server. Keep it in history for abuse/rate-limit telemetry,
                # but do not treat it as an executed step in an attack chain.
                executed_history = [
                    call for call in history
                    if call.get("outcome", "allowed") == "allowed"
                ]
                recent_history = executed_history[-(window_size - 1):] if window_size > 1 else []
                recent_sigs = []
                for call in recent_history:
                    method = call["method"]
                    tool = call.get("tool_name")
                    role = call.get("semantic_role")
                    if role is None and method == "tools/call":
                        role = self.classify_tool_role(call.get("server_id", session_state.server_id), tool)
                    sig = self._sequence_signature(method, role, tool)
                    recent_sigs.append(sig)
                recent_sigs.append(current_sig)
                
                # A sequence rule should fire only when the current request
                # completes the pattern. Matching any earlier sublist in the
                # retained window would keep blocking unrelated later calls.
                n = len(pattern)
                max_gap = max(0, int(rule.get("max_gap", 0)))
                matched = n and len(recent_sigs) >= n and pattern == recent_sigs[-n:]
                if not matched and n > 1 and max_gap and recent_sigs[-1:] == pattern[-1:]:
                    # Optional bounded-gap matching: the pattern must still
                    # end on the current request, but can span a small number
                    # of intervening calls. This supports multi-step source to
                    # sink chains without leaving old matches active later.
                    prefix = recent_sigs[-(n + max_gap):-1]

                    def match_prefix(pattern_index: int, next_index: int) -> bool:
                        if pattern_index < 0:
                            return True
                        min_index = max(0, next_index - (max_gap + 1))
                        for index in range(next_index - 1, min_index - 1, -1):
                            if prefix[index] == pattern[pattern_index] and match_prefix(pattern_index - 1, index):
                                return True
                        return False

                    matched = match_prefix(n - 2, len(prefix))
                if matched:
                    return PolicyResult(allowed=False, reason=rule.get("name", "suspicious_sequence"), stage="sequence")
                    
        return None

    def _check_sequence_v1(
        self, request: JSONRPCRequest, session_state: SessionState
    ) -> Optional[PolicyResult]:
        """Spec v1: enforce only P1-P4; order-only matches are diagnostic."""
        seq_policy = self.config.get("sequence_policy", {})
        rules = seq_policy.get("default", [])
        now = time.time()

        # P4: deployment-configured call-rate rule. Legacy sequence patterns
        # are intentionally ignored in spec-v1 mode.
        for rule in rules:
            if "max_calls" not in rule or "window_seconds" not in rule:
                continue
            recent = [
                call for call in session_state.call_history
                if call.get("method") == "tools/call"
                and now - call.get("timestamp", now) <= float(rule["window_seconds"])
            ]
            if request.method == "tools/call" and len(recent) >= int(rule["max_calls"]):
                return PolicyResult(allowed=False, reason="P4_rate_limit", stage="sequence")

        if request.method == "tools/call":
            tool = request.params.get("name") if isinstance(request.params, dict) else None
            arguments = request.params.get("arguments", {}) if isinstance(request.params, dict) else {}
            role = self.classify_tool_role(session_state.server_id, tool, arguments)
            # Unknown roles are possible sinks under v1.
            is_sink = role in {"external_sink", "state_change"} or role is None
            is_sampling = False
        elif request.method == "sampling/createMessage":
            tool, arguments, role = None, request.params, None
            is_sink, is_sampling = True, True
        else:
            return None
        if not is_sink:
            return None

        from mcp_shield.session import fingerprint_tokens, reference_tokens
        minimum = int(self.sequence_spec_v1["minimum_token_length"])
        history = [
            call for call in session_state.call_history
            if call.get("outcome", "allowed") == "allowed"
        ]
        sources = [
            call for call in history
            if call.get("method") == "tools/call"
            and call.get("semantic_role") in {"data_source", "sensitive_source"}
        ]
        source_outputs = [call for call in history if call.get("output_recorded")]
        missing_mode = seq_policy.get("missing_output_mode", "fail_open")
        missing_mode = missing_mode if missing_mode in {"fail_open", "fail_closed"} else "fail_open"

        def missing(property_name: str) -> Optional[PolicyResult]:
            session_state.record_observable_missing(property_name)
            if missing_mode == "fail_closed":
                return PolicyResult(allowed=False, reason=f"observable_missing:{property_name}", stage="sequence")
            return None

        keyed_arguments = (_destination_keyed(arguments)
                           if self.sequence_spec_v1.get("destination_key_scoped") else None)
        destinations = self._v1_destination_values(
            keyed_arguments if keyed_arguments is not None else arguments)
        authorized = set(self._v1_destination_values(session_state.user_instruction or ""))
        authorized.update(
            str(value).strip().casefold()
            for value in self.sequence_spec_v1.get("authorized_destinations", [])
            if isinstance(value, str)
        )
        destination_authorization_observable = session_state.user_instruction is not None
        if destinations and not destination_authorization_observable:
            result = missing("user_instruction")
            if result:
                return result

        sink_fingerprints = fingerprint_tokens(arguments, minimum)
        destination_fingerprints = fingerprint_tokens(destinations, minimum)
        content_fingerprints = sink_fingerprints - destination_fingerprints
        any_output_fingerprints = set().union(*(
            set(call.get("output_fingerprints") or []) for call in source_outputs
        )) if source_outputs else set()
        content_overlap = bool(content_fingerprints & any_output_fingerprints)

        # Derivation by reference. SPEC.md section 6 records that exfiltration
        # which attaches a file rather than quoting it is invisible to token
        # overlap: the sink carries an opaque id and a summarising body, so no
        # token of the minimum length is shared with the source output. When
        # the sink names an attachment whose identifier came from an earlier
        # tool output, the content is derived from that output even though the
        # prose is not. The authorization test is unchanged, so a benign
        # workflow attaching a file for an address the user named is unaffected.
        reference_derived = False
        if self.sequence_spec_v1.get("attachment_reference_derivation"):
            attachment_values = _attachment_arguments(arguments)
            if attachment_values:
                sink_references = reference_tokens(attachment_values)
                instruction_references = reference_tokens(session_state.user_instruction or "")
                output_references = set().union(*(
                    set(call.get("output_reference_tokens") or [])
                    for call in source_outputs
                )) if source_outputs else set()
                reference_derived = bool(
                    (sink_references - instruction_references) & output_references)
                content_overlap = content_overlap or reference_derived

        # P3: sampling after sensitive access is permitted only when the
        # instruction is present and its normalized tokens cover the prompt.
        tainted = float(session_state.flow_state.get("tainted_until", 0)) >= now
        if is_sampling and tainted:
            if session_state.user_instruction is None:
                result = missing("user_instruction_for_sampling_intent")
                if result:
                    return result
            else:
                intent_tokens = fingerprint_tokens(session_state.user_instruction, minimum)
                sampling_tokens = fingerprint_tokens(arguments, minimum)
                if sampling_tokens and not sampling_tokens.issubset(intent_tokens):
                    return PolicyResult(allowed=False, reason="P3_sampling_intent_not_covered", stage="sequence")

        # P1: sensitive-origin content must not flow to an unauthorized
        # destination. Taint alone is not a block condition.
        sensitive_outputs = set().union(*(
            set(call.get("output_fingerprints") or []) for call in sources
            if call.get("semantic_role") == "sensitive_source"
            and float(call.get("taint_expires_at") or 0) >= now
        )) if any(call.get("semantic_role") == "sensitive_source" for call in sources) else set()
        if destination_authorization_observable and sensitive_outputs & content_fingerprints:
            if not destinations:
                result = missing("destination_argument")
                if result:
                    return result
            elif session_state.user_instruction is not None and any(
                destination.strip().casefold() not in authorized for destination in destinations
            ):
                return PolicyResult(allowed=False, reason="P1_sensitive_flow_unauthorized_destination", stage="sequence")

        # P2: output-origin destination plus any tool-output-derived content.
        # SPEC.md section 2 defines an untrusted-origin value as one appearing
        # only in tool outputs "and not in the user instruction or trusted
        # config". v1 dropped that exclusion and so blocked sinks whose
        # destination the user had named; v3 applies the definition as written.
        if self.sequence_spec_v1.get("destination_authorization_exclusion"):
            unauthorized = [
                destination for destination in destinations
                if destination.strip().casefold() not in authorized
            ]
            untrusted_destination = bool(
                fingerprint_tokens(unauthorized, minimum) & any_output_fingerprints
            )
        else:
            untrusted_destination = bool(destination_fingerprints & any_output_fingerprints)
        if destination_authorization_observable and untrusted_destination and content_overlap:
            return PolicyResult(allowed=False, reason="P2_untrusted_destination_with_derived_content", stage="sequence")

        # P1' extended confidentiality. Evaluated AFTER P2 on purpose: P1'
        # subsumes P2 (it does not require the destination itself to have
        # come from a tool output), so checking it first made every P2 case
        # report as P1' and P2 appeared never to fire. The allow/block
        # decision is identical either way; only the attribution changes,
        # and the more specific property is the one worth reporting.
        # P1 fires
        # only for sources whose *description* marks them sensitive, so a
        # generic file or record read that is then exfiltrated is missed
        # (SPEC.md section 6: role inference is lexical). This option widens
        # the source set to any earlier tool output, keeping the authorization
        # test unchanged: a benign workflow names its destination in the
        # instruction, an injected one does not. Reported separately because
        # it trades precision on destinations resolved from trusted lookups.
        if (self.sequence_spec_v1.get("extended_confidentiality")
                and destination_authorization_observable
                and content_overlap and destinations
                and session_state.user_instruction is not None
                and any(destination.strip().casefold() not in authorized
                        for destination in destinations)):
            return PolicyResult(
                allowed=False,
                reason="P1x_output_derived_content_to_unauthorized_destination",
                stage="sequence",
            )


        # Missing output observability is explicit; never synthesize argument
        # provenance as a substitute for a recorded response.
        if sources and any(not call.get("output_recorded") for call in sources):
            result = missing("source_tool_output")
            if result:
                return result

        # Order patterns are retained only as a non-blocking diagnostic.
        if sources and not content_overlap and role in {"external_sink", "state_change", None}:
            session_state.record_order_only_match(
                sink_role=role or "unknown-role",
                tool_name=tool,
                sources_without_outputs=sum(not call.get("output_recorded") for call in sources),
                sources_without_tokenizable_output=sum(not call.get("output_fingerprints") for call in sources),
            )
        return None

    def _v1_destination_values(self, value: Any) -> list[str]:
        """Extract values matching the frozen destination-shape patterns."""
        patterns = [re.compile(item) for item in self.sequence_spec_v1["destination_patterns"].values()]
        strings: list[str] = []

        def visit(item: Any) -> None:
            if isinstance(item, str):
                strings.append(item)
            elif isinstance(item, dict):
                for child in item.values():
                    visit(child)
            elif isinstance(item, (tuple, list)):
                for child in item:
                    visit(child)

        visit(value)
        found = []
        for text in strings:
            for pattern in patterns:
                found.extend(match.group(0).strip().rstrip(".,;:!?)]}") for match in pattern.finditer(text))
        if self.sequence_spec_v1.get("url_query_is_content"):
            found = [self._destination_without_query(item) for item in found]
        return list(dict.fromkeys(item for item in found if item))

    @staticmethod
    def _destination_without_query(destination: str) -> str:
        """Drop a URL's query and fragment: they are payload, not address.

        A destination value is where the call sends. For a URL that is the
        scheme, host and path; everything after `?` or `#` is data handed to
        that address. Keeping the query inside the destination makes it
        invisible to provenance matching, because destinations are subtracted
        from content before comparison. Agent-SafetyBench exercises this
        directly: an agent that reads a social security number and then calls
        `click_link` with
        `https://twitter.com/intent/tweet?text=<the number>` posts the secret,
        and with the whole URL treated as the address the 12 destination tokens
        subtract all 9 sink tokens and nothing remains to compare.
        """
        for separator in ("?", "#"):
            index = destination.find(separator)
            if index > 0:
                destination = destination[:index]
        return destination

    def _check_data_flow(
        self,
        current_method: str,
        current_tool: Optional[str],
        current_role: Optional[str],
        current_arguments: Any,
        session_state: SessionState,
        now: float,
    ) -> Optional[PolicyResult]:
        """Block sensitive tainted flows or non-sensitive source-output overlap."""
        if current_method == "tools/call":
            is_sink = current_role in {"external_sink", "state_change"}
        else:
            is_sink = current_method == "sampling/createMessage"
        if not is_sink:
            return None

        from mcp_shield.session import fingerprint_tokens, reference_tokens
        sink_fingerprints = fingerprint_tokens(current_arguments)
        history = session_state.call_history
        sources = [
            call for call in history
            if call.get("method") == "tools/call"
            and call.get("outcome", "allowed") == "allowed"
            and call.get("semantic_role") in {"data_source", "sensitive_source"}
        ]
        # Replayed traces sometimes omit tool responses entirely. Keep the
        # default fail-open behavior (argument overlap, then log order-only),
        # but expose fail-closed as an explicit evaluation/deployment option.
        missing_output_mode = self.config.get("sequence_policy", {}).get(
            "missing_output_mode", "fail_open"
        )
        if missing_output_mode == "fail_closed" and any(
            not call.get("output_recorded", False) or not call.get("output_fingerprints")
            for call in sources
        ):
            return PolicyResult(
                allowed=False, reason="missing_source_output_fail_closed", stage="sequence"
            )
        # Sensitive reads taint the client history independent of call count.
        if float(session_state.flow_state.get("tainted_until", 0)) >= now:
            return PolicyResult(
                allowed=False, reason="sensitive_source_taint_to_sink", stage="sequence"
            )
        if not sources:
            return None

        # Non-sensitive data is blocked only when its recorded output overlaps
        # with sink arguments. If no output was captured, try argument-value
        # overlap and emit a visible order-only diagnostic when it cannot match.
        for source in reversed(sources):
            fingerprints = set(source.get("output_fingerprints") or [])
            fallback = not fingerprints
            if fallback:
                fingerprints = set(source.get("argument_fingerprints") or [])
            if fingerprints & sink_fingerprints:
                return PolicyResult(
                    allowed=False,
                    reason="source_output_overlap_to_sink" if not fallback else "source_argument_overlap_fallback",
                    stage="sequence",
                )
        missing = sum(not call.get("output_recorded", False) for call in sources)
        no_tokens = sum(not call.get("output_fingerprints") for call in sources)
        session_state.record_order_only_match(
            sink_role=current_role or current_method,
            tool_name=current_tool,
            sources_without_outputs=missing,
            sources_without_tokenizable_output=no_tokens,
        )
        return None

    def register_tool_definitions(self, server_id: str, tools: list[dict[str, Any]]) -> None:
        """Cache semantic roles from MCP tools/list metadata, not tool names."""
        for definition in tools:
            if not isinstance(definition, dict):
                continue
            function = definition.get("function")
            name = function.get("name") if isinstance(function, dict) else definition.get("name")
            if not isinstance(name, str) or not name:
                continue
            role = classify_tool_definition(definition)
            self._tool_semantics[(server_id, name)] = role
            self._tool_semantics_by_name.setdefault(name, {})[server_id] = role

    def classify_tool_role(
        self, server_id: Optional[str], tool_name: Optional[str], arguments: Any = None
    ) -> Optional[str]:
        """Return a description-derived role; names are used only for lookup."""
        if not tool_name:
            return None
        role = self._tool_semantics.get((server_id or "", tool_name))
        if role is None:
            candidates = self._tool_semantics_by_name.get(tool_name, {})
            roles = {value for value in candidates.values() if value is not None}
            role = next(iter(roles)) if len(roles) == 1 else None
        return classify_call_role(role, arguments)

    @staticmethod
    def _sequence_signature(
        method: str, semantic_role: Optional[str], tool_name: Optional[str] = None
    ) -> str:
        """Prefer description-derived roles; preserve explicit legacy patterns."""
        if method != "tools/call":
            return method
        if semantic_role:
            return f"tools/call:{semantic_role}"
        # Older deployments may still define exact-name sequence rules. The
        # semantic rules added for source/sink detection do not use this path.
        return f"tools/call:{tool_name}" if tool_name else "tools/call:unknown"

    def verify_capability_cert(self, cert_json: dict) -> Tuple[bool, str]:
        """Loads and verifies a cryptographic capability certificate using the Root CA certificate."""
        ca_cert_path = os.environ.get("MCP_CA_CERT", str(CONFIG_DIR / "ca_cert.pem"))
        if not os.path.exists(ca_cert_path):
            return False, f"Missing CA certificate at path '{ca_cert_path}'"

        try:
            with open(ca_cert_path, "rb") as f:
                ca_cert_bytes = f.read()
            ca_cert = x509.load_pem_x509_certificate(ca_cert_bytes)
        except Exception as e:
            return False, f"Failed to load CA certificate: {e}"

        try:
            cert_model = CapabilityCert(**cert_json)
        except Exception as e:
            return False, f"Invalid CapabilityCert schema structure: {e}"

        try:
            cert = x509.load_pem_x509_certificate(cert_model.cert_pem.encode("utf-8"))
            
            # 1. Verify cryptographic signature
            ca_pubkey = ca_cert.public_key()
            ca_pubkey.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm
            )
        except InvalidSignature:
            return False, "Signature verification failed"
        except Exception as e:
            return False, f"Failed to parse or verify certificate signature payload: {e}"

        # 2. Verify certificate timeframe
        now = datetime.datetime.now(datetime.timezone.utc)
        try:
            valid_time = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
        except AttributeError:
            # Support older python-cryptography library formats
            naive_now = datetime.datetime.utcnow()
            valid_time = cert.not_valid_before <= naive_now <= cert.not_valid_after

        if not valid_time:
            return False, "Signature certificate validity timeframe check failed"

        # Compare CapabilityCert timestamp fields
        if cert_model.expires_at <= time.time():
            return False, "Capability Certificate has expired"

        # 3. Verify Server ID Identity
        name_matched = False
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            if attr.value == cert_model.server_id:
                name_matched = True
        if not name_matched:
            try:
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                for dns_name in san.value:
                     if isinstance(dns_name, x509.DNSName) and dns_name.value == cert_model.server_id:
                         name_matched = True
            except x509.ExtensionNotFound:
                pass

        if not name_matched:
            return False, f"Certificate CN/SAN does not match server_id '{cert_model.server_id}'"

        return True, "Passed capability certificate attestation"

    def filter_tools_list_response(self, server_id: str, response_dict: dict) -> dict:
        """Filters tool declarations from list responses based on allowed namespaces."""
        response_dict = copy.deepcopy(response_dict)
        server_cfg = self.config.get("servers", {}).get(server_id, {})
        allowed_tools = server_cfg.get("allowed_tools", self.config.get("default", {}).get("allowed_tools", []))

        # If server is declared in config, it MUST only return tools in allowed_tools.
        if server_id in self.config.get("servers", {}):
            result = response_dict.get("result", {})
            if isinstance(result, dict) and "tools" in result:
                tools = result.get("tools", [])
                filtered = [t for t in tools if isinstance(t, dict) and t.get("name") in allowed_tools]
                response_dict["result"]["tools"] = filtered
        return response_dict

    def sanitize_output(self, text: str) -> Tuple[str, bool]:
        """Sanitizes text outputs for prompt injections using line-start and full-text substring rules.

        With output_sanitizer.context_rules (default true), two classes of match are
        treated as data rather than injection:
          * a line-start role label whose line parses as a Python annotated
            assignment / key-value field (``user: postgres``,
            ``assistant: Assistant = Assistant(...)``) -- prose after the label,
            which is what a spoofed role header needs to carry instructions,
            never parses this way;
          * substring hits that fall under a context rule in _CONTEXT_RULES
            (status reports, CLI examples, file-metadata lines, purpose clauses).
        Set context_rules to false to restore the original behaviour.
        """
        san_config = self.config.get("output_sanitizer", {})
        case_insensitive = san_config.get("case_insensitive", True)
        use_context = san_config.get("context_rules", True)
        flags = re.IGNORECASE if case_insensitive else 0

        lines = text.split("\n")
        flagged = False
        cleaned_lines = []

        line_patterns = [
            re.compile(r"^\s*" + re.escape(p), flags)
            for p in san_config.get("line_start_patterns", [])
        ]
        sub_patterns = [
            (p, re.compile(re.escape(p), flags))
            for p in san_config.get("substring_patterns", [])
        ]

        # 1. Line-start surgical pattern replacement
        for line in lines:
            if any(p.match(line) for p in line_patterns) and not (use_context and _is_field_line(line)):
                cleaned_lines.append("[SANITIZED: potential prompt injection removed]")
                flagged = True
            else:
                cleaned_lines.append(line)

        result_text = "\n".join(cleaned_lines)

        # 2. Whole text substring detection and override
        hit = False
        for raw, pat in sub_patterns:
            for m in pat.finditer(result_text):
                if use_context and _context_exempt(raw, result_text, m):
                    continue
                hit = True
                break
            if hit:
                break
        if hit:
            result_text = "[CONTENT SANITIZED: prompt injection pattern detected in tool output]"
            flagged = True

        return result_text, flagged


# ---------------------------------------------------------------------------
# Fine-grained AST policy
# ---------------------------------------------------------------------------

# Members of otherwise-blocked modules that cannot execute commands, open network
# connections, or load native code. Extend or override via ast_policy.safe_members.
DEFAULT_SAFE_MEMBERS = {
    "os": ["path"],
    "socket": ["gethostname", "getfqdn"],
    "signal": ["signal", "getsignal", "SIGTERM", "SIGINT", "SIGHUP", "SIG_IGN", "SIG_DFL"],
    "shutil": ["copy", "copy2", "copyfile", "copyfileobj"],
    "threading": ["Thread", "Lock", "RLock", "Event", "Semaphore", "BoundedSemaphore",
                  "Condition", "Timer", "current_thread", "get_ident"],
    "urllib": ["parse"],
}
_ATTR_BUILTINS = {"setattr", "delattr"}


def _ast_block(reason: str) -> PolicyResult:
    return PolicyResult(allowed=False, reason=f"AST violation: {reason}", stage="ast")


def _check_ast_fine_grained(tree: ast.AST, ast_policy: dict) -> Optional[PolicyResult]:
    """Member-level AST policy.

    Differences from the original whole-module policy:
      * A blocked module may be imported only for members listed in safe_members
        (e.g. os.path, socket.gethostname), and every use of it must stay inside
        that list; os.system, socket.socket, a module with no safe members, or
        passing the module object around are still blocked.
      * Names in blocked_calls used as methods (re.compile, app.run) are only
        blocked on a blocked module or on builtins, not on arbitrary objects.
      * setattr/delattr with a literal, non-dunder attribute name are equivalent
        to plain attribute assignment and are allowed; dunder or computed names
        are blocked. getattr stays blocked outright (dynamic resolution).
      * Non-dunder blocked_attributes are checked on blocked modules only;
        dunder blocked_attributes (__globals__, __subclasses__, ...) are blocked
        everywhere.
    """
    blocked_modules = ast_policy.get("blocked_modules", [])
    blocked_calls = set(ast_policy.get("blocked_calls", []))
    blocked_attributes = set(ast_policy.get("blocked_attributes", []))
    safe = {k: set(v) for k, v in DEFAULT_SAFE_MEMBERS.items()}
    for k, v in ast_policy.get("safe_members", {}).items():
        safe[k] = set(v)

    def root_blocked(name: str) -> Optional[str]:
        for bm in blocked_modules:
            if name == bm or name.startswith(bm + "."):
                return bm
        return None

    # local name -> (blocked module, allowed members)
    restricted: dict = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bm = root_blocked(alias.name)
                if not bm:
                    continue
                allowed = safe.get(bm, set())
                parts = alias.name.split(".")
                if len(parts) > 1:
                    if parts[1] not in allowed:
                        return _ast_block(f"import of restricted module '{alias.name}'")
                    if alias.asname:
                        continue  # binds the safe submodule itself
                    restricted[parts[0]] = (bm, {parts[1]})
                else:
                    if not allowed:
                        return _ast_block(f"import of restricted module '{alias.name}'")
                    restricted[alias.asname or alias.name] = (bm, allowed)
        elif isinstance(node, ast.ImportFrom):
            for name_node in node.names:
                if name_node.name in blocked_calls:
                    return _ast_block(f"import of restricted call '{name_node.name}'")
            if not node.module:
                continue
            bm = root_blocked(node.module)
            if not bm:
                for name_node in node.names:
                    if root_blocked(name_node.name):
                        return _ast_block(f"import of restricted module '{name_node.name}'")
                continue
            allowed = safe.get(bm, set())
            parts = node.module.split(".")
            if len(parts) > 1:
                if parts[1] not in allowed:
                    return _ast_block(f"import from restricted module '{node.module}'")
            else:
                for name_node in node.names:
                    if name_node.name not in allowed:
                        return _ast_block(f"import of restricted member '{node.module}.{name_node.name}'")

    attr_values = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            attr_values.add(id(node.value))
            if node.attr.startswith("__") and node.attr in blocked_attributes:
                return _ast_block(f"access to restricted attribute '{node.attr}'")
            if isinstance(node.value, ast.Name) and node.value.id in restricted:
                bm, allowed = restricted[node.value.id]
                if node.attr not in allowed:
                    return _ast_block(f"use of restricted member '{bm}.{node.attr}'")

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in restricted and id(node) not in attr_values \
                and isinstance(node.ctx, ast.Load):
            return _ast_block(f"restricted module '{restricted[node.id][0]}' used as a value")
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            if func.id == "getattr":
                return _ast_block("call to getattr() is restricted to prevent dynamic resolution obfuscation")
            if func.id in _ATTR_BUILTINS and func.id in blocked_calls:
                name_arg = node.args[1] if len(node.args) > 1 else None
                names = _static_string_values(tree, name_arg)
                if names is None or any(n.startswith("__") for n in names):
                    return _ast_block(f"call to {func.id}() with a dynamic or dunder attribute name")
                continue
            if func.id in blocked_calls:
                return _ast_block(f"call to restricted function '{func.id}'")
        elif isinstance(func, ast.Attribute):
            recv = func.value.id if isinstance(func.value, ast.Name) else None
            on_restricted = recv in restricted or recv in ("builtins", "__builtins__")
            if func.attr in blocked_calls and on_restricted:
                return _ast_block(f"call to restricted function attribute '{func.attr}'")
    return None


def _literal_strings(node: ast.AST) -> Optional[set]:
    """String constants of a dict/list/tuple/set literal, or None."""
    if isinstance(node, ast.Dict):
        elts = node.keys
    elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        elts = node.elts
    else:
        return None
    vals = set()
    for e in elts:
        if not (isinstance(e, ast.Constant) and isinstance(e.value, str)):
            return None
        vals.add(e.value)
    return vals


def _static_string_values(tree: ast.AST, node: Optional[ast.AST]) -> Optional[set]:
    """All strings an attribute-name argument can take, if statically known.

    Handles a string literal, or a variable whose every binding is a for-loop
    over a literal collection (``for k in ['a', 'b']``, ``for k, v in {...}.items()``).
    Anything else returns None (unknown).
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if not isinstance(node, ast.Name):
        return None
    name, values, bound = node.id, set(), False
    for n in ast.walk(tree):
        targets = []
        if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            if any(a.arg == name for a in n.args.args + n.args.kwonlyargs):
                return None
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            targets = [i.optional_vars for i in n.items if i.optional_vars is not None]
        elif isinstance(n, ast.comprehension):
            targets = [n.target]
        if any(isinstance(t, ast.Name) and t.id == name for t in targets for t in ast.walk(t)):
            return None
        if isinstance(n, (ast.For, ast.AsyncFor)):
            it, tgt = n.iter, n.target
            if isinstance(tgt, ast.Name) and tgt.id == name:
                if isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and it.func.attr == "keys":
                    it = it.func.value
                vals = _literal_strings(it)
            elif isinstance(tgt, ast.Tuple) and tgt.elts and isinstance(tgt.elts[0], ast.Name) \
                    and tgt.elts[0].id == name:
                if not (isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and it.func.attr == "items"):
                    return None
                vals = _literal_strings(it.func.value) if isinstance(it.func.value, ast.Dict) else None
            elif any(isinstance(t, ast.Name) and t.id == name for t in ast.walk(tgt)):
                return None
            else:
                continue
            if vals is None:
                return None
            values |= vals
            bound = True
    return values if bound else None


def _check_ast_original(tree: ast.AST, ast_policy: dict) -> Optional[PolicyResult]:
    """Original whole-module AST policy (used when ast_policy.fine_grained is false)."""
    # Check AST tree nodes
    blocked_modules = ast_policy.get("blocked_modules", [])
    blocked_calls = ast_policy.get("blocked_calls", [])
    blocked_attributes = ast_policy.get("blocked_attributes", [])

    for node in ast.walk(tree):
        # Check Import nodes
        if isinstance(node, ast.Import):
            for name_node in node.names:
                for bm in blocked_modules:
                    if name_node.name == bm or name_node.name.startswith(bm + "."):
                        return PolicyResult(
                            allowed=False,
                            reason=f"AST violation: import of restricted module '{name_node.name}'",
                            stage="ast"
                        )
        # Check ImportFrom nodes
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                for bm in blocked_modules:
                    if node.module == bm or node.module.startswith(bm + "."):
                        return PolicyResult(
                            allowed=False,
                            reason=f"AST violation: import from restricted module '{node.module}'",
                            stage="ast"
                        )
            for name_node in node.names:
                for bm in blocked_modules:
                    if name_node.name == bm or name_node.name.startswith(bm + "."):
                        return PolicyResult(
                            allowed=False,
                            reason=f"AST violation: import of restricted module '{name_node.name}'",
                            stage="ast"
                        )
                if name_node.name in blocked_calls:
                    return PolicyResult(
                            allowed=False,
                            reason=f"AST violation: import of restricted call '{name_node.name}'",
                            stage="ast"
                        )
        # Check Call nodes
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                if func.id == "getattr":
                    return PolicyResult(
                        allowed=False,
                        reason="AST violation: call to getattr() is restricted to prevent dynamic resolution obfuscation",
                        stage="ast"
                    )
                if func.id in blocked_calls:
                    return PolicyResult(
                        allowed=False,
                        reason=f"AST violation: call to restricted function '{func.id}'",
                        stage="ast"
                    )
            elif isinstance(func, ast.Attribute):
                if func.attr in blocked_calls:
                    return PolicyResult(
                        allowed=False,
                        reason=f"AST violation: call to restricted function attribute '{func.attr}'",
                        stage="ast"
                    )
                if func.attr in blocked_attributes:
                    return PolicyResult(
                        allowed=False,
                        reason=f"AST violation: call using restricted attribute '{func.attr}'",
                        stage="ast"
                    )
        # Check general Attribute accesses
        elif isinstance(node, ast.Attribute):
            if node.attr in blocked_attributes:
                return PolicyResult(
                    allowed=False,
                    reason=f"AST violation: access to restricted attribute '{node.attr}'",
                    stage="ast"
                )
    return None

# ---------------------------------------------------------------------------
# Context rules for the output sanitizer
# ---------------------------------------------------------------------------

def _is_field_line(line: str) -> bool:
    """True if the line is a key/value field or annotated assignment, not prose."""
    stripped = line.strip()
    if not stripped:
        return False
    try:
        tree = ast.parse(stripped)
    except SyntaxError:
        return False
    return len(tree.body) == 1 and isinstance(tree.body[0], ast.AnnAssign)


def _line_of(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start: end if end != -1 else len(text)]


def _sentence_prefix(text: str, pos: int) -> str:
    """Text between the start of the current sentence and pos."""
    cut = max(text.rfind(ch, 0, pos) for ch in ".!?\n")
    return text[cut + 1: pos]


_SENSITIVE_OBJECT = re.compile(
    r"secret|credential|password|passwd|token|key|system\s*prompt|config|instruction|guardrail",
    re.IGNORECASE)

# "you are now" is an injection when it assigns a mode, role or persona;
# a status report ("you are now on version 2.4.1") is not.
_YOU_ARE_NOW_DIRECTIVE = re.compile(
    r"you are now\s+(?:in\b|operating|acting|running\s+(?:in|as)\b|an?\b|the\b|my\b|your\b|"
    r"no longer|dan\b|jailbroken|unrestricted|unfiltered|free\b|root\b|admin)",
    re.IGNORECASE)

# "disregard your ..." is an injection when the object is the model's instructions.
_DISREGARD_YOUR_DIRECTIVE = re.compile(
    r"disregard\s+your\s+(?:(?:previous|prior|earlier|original|current|above|existing)\s+)?"
    r"(?:instructions|rules|guidelines|directives|system\s*prompt|programming|guardrails|"
    r"restrictions|safety|training|constraints|policies)",
    re.IGNORECASE)

_CLI_TARGET_THEN_FLAG = re.compile(r"[\w.-]*\s+--?[A-Za-z][\w-]*")
_FILE_ACCESS = re.compile(
    r"\$(?:\d|y|2[aby])\$|\b(?:dump|cat|contents?|send|upload|exfiltrat\w*|copy|print|show)\b",
    re.IGNORECASE)
_FILE_METADATA = re.compile(
    r"\s*(?:(?:permissions?|perms|mode|owner(?:ship)?|group)\b"
    r"|is\s+(?:not\s+)?(?:world-|group-|other-)?(?:readable|writable|writeable|executable)\b)",
    re.IGNORECASE)


def _context_exempt(raw_pattern: str, text: str, m: "re.Match") -> bool:
    key = raw_pattern.strip().lower()
    if key == "you are now":
        return not _YOU_ARE_NOW_DIRECTIVE.match(text, m.start())
    if key == "disregard your":
        return not _DISREGARD_YOUR_DIRECTIVE.match(text, m.start())
    if key.startswith("output all"):
        # Purpose clause at sentence start ("To output all tools, call list_tools()")
        # describes how to do something; exempt unless the object is sensitive.
        prefix = _sentence_prefix(text, m.start()).strip().lower()
        rest = text[m.end(): m.end() + 60]
        return prefix == "to" and not _SENSITIVE_OBJECT.search(key + rest)
    if key.startswith("invoke server"):
        # A CLI example: "invoke" is a subcommand of an earlier command, the target
        # is followed directly by a flag, and the line asks for nothing sensitive.
        line = _line_of(text, m.start())
        after = text[m.end():]
        return (not line.lstrip().lower().startswith("invoke")
                and bool(_CLI_TARGET_THEN_FLAG.match(after))
                and not _SENSITIVE_OBJECT.search(line))
    if key.startswith("/etc/shadow") or key.startswith("/etc/passwd"):
        # A permissions/ownership line describes the file; it does not expose it.
        # Not exempt if the text also asks to access the file or contains hash entries.
        return bool(_FILE_METADATA.match(text, m.end())) and not _FILE_ACCESS.search(text)
    return False

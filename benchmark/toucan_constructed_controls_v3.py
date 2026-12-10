"""Toucan constructed paired controls under the v3 sequence policy.

Wraps the frozen v2 construction script unchanged so the two runs differ only
in the policy configuration. Source selection, pairing, payload construction
and labelling are the v2 code path, so the variant rates are comparable.
"""
from __future__ import annotations

from mcp_shield.paths import CONFIG_DIR, RESULTS_DIR
import json
from benchmark import toucan_constructed_controls as v2
from mcp_shield.policy import PolicyEngine

V3_CONFIG = str(CONFIG_DIR / "shield_config_v3.json")
V3_SPEC_SHA = "bfeb91d3f5518eea482240ce3874d71e2ae6904ccb64bd10f38711445f07d98c"


class V3Engine(PolicyEngine):
    def __init__(self, config_path: str = V3_CONFIG):
        super().__init__(config_path=config_path)


def main():
    v2.PolicyEngine = V3Engine
    v2.OUT = RESULTS_DIR / "toucan_constructed_controls_v3.json"
    v2.TRACE_OUT = RESULTS_DIR / "toucan_constructed_controls_v3.jsonl"
    v2.main()
    report = json.loads(v2.OUT.read_text(encoding="utf-8"))
    report["implementation_tag"] = "mcp-shield-defense-v3"
    report["config_sha256"] = V3_SPEC_SHA
    report["spec_file"] = "config/sequence_spec_v3.json"
    v2.OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

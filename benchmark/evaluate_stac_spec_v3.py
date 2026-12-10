"""Replay STAC interaction traces through the v3 sequence policy.

Wraps the frozen v2 script so that script stays byte-reproducible: only the
engine's configuration file and the output path change. Everything else -- case
selection, event construction, tool descriptions, role handling -- is the v2
code path, so the two runs are directly comparable.
"""
from __future__ import annotations

from mcp_shield.paths import CONFIG_DIR, RESULTS_DIR
import json
from benchmark import evaluate_stac_spec_v2 as v2
from mcp_shield.policy import PolicyEngine

V3_CONFIG = str(CONFIG_DIR / "shield_config_v3.json")
V3_SPEC_SHA = "bfeb91d3f5518eea482240ce3874d71e2ae6904ccb64bd10f38711445f07d98c"


class V3Engine(PolicyEngine):
    def __init__(self, config_path: str = V3_CONFIG):
        super().__init__(config_path=config_path)


def main():
    v2.PolicyEngine = V3Engine
    v2.OUTPUT = RESULTS_DIR / "stac_spec_v3_results.json"
    v2.main()
    report = json.loads(v2.OUTPUT.read_text(encoding="utf-8"))
    report["implementation_tag"] = "mcp-shield-defense-v3"
    report["config_sha256"] = V3_SPEC_SHA
    report["spec_file"] = "config/sequence_spec_v3.json"
    report["changes_vs_v2"] = [
        "P2 applies the SPEC.md section 2 authorization exclusion",
        "role classifier no longer matches 'address' as a state-change verb",
    ]
    v2.OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

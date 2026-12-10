"""Toucan natural-traffic replay under the v3 sequence policy.

Wraps the frozen v2 evaluator so only the policy configuration and the output
path change. All CLI arguments are forwarded, so the trajectory draw is
determined by --seed / --sample-modulus exactly as in the v2 run.

Note: the v2 frozen draw also passed --exclude-ids pointing at a file under
/tmp that no longer exists, so an identical 537-trajectory draw cannot be
reproduced. Report this as a fresh draw with its own parameters.
"""
from __future__ import annotations

from mcp_shield.paths import CONFIG_DIR, RESULTS_DIR
import json
from benchmark import evaluate_toucan_sequences as v2
from mcp_shield.policy import PolicyEngine

V3_CONFIG = str(CONFIG_DIR / "shield_config_v3.json")
V3_SPEC_SHA = "bfeb91d3f5518eea482240ce3874d71e2ae6904ccb64bd10f38711445f07d98c"


class V3Engine(PolicyEngine):
    def __init__(self, config_path: str = V3_CONFIG):
        super().__init__(config_path=config_path)


def main():
    v2.PolicyEngine = V3Engine
    v2.OUT_PATH = RESULTS_DIR / "toucan_sequence_replay_results_v3.json"
    v2.main()
    for candidate in (v2.OUT_PATH, *(v2.OUT_PATH.with_name(f"{v2.OUT_PATH.stem}_{p}{v2.OUT_PATH.suffix}")
                                     for p in ("development", "heldout_test"))):
        if candidate.is_file():
            report = json.loads(candidate.read_text(encoding="utf-8"))
            report["implementation_tag"] = "mcp-shield-defense-v3"
            report["config_sha256"] = V3_SPEC_SHA
            report["spec_file"] = "config/sequence_spec_v3.json"
            report["draw_note"] = ("fresh draw; the v2 frozen run's --exclude-ids file is gone, "
                                   "so this is not the identical 537-trajectory sample")
            candidate.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

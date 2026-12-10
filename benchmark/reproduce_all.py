"""Run every evaluation stage in dependency order.

Each stage is a module under ``benchmark/`` and writes its output to
``benchmark/results/``. The two Toucan caches scan 1.6M parquet rows and are
built once; afterwards they are skipped.

Usage::

    python -m benchmark.reproduce_all              # everything
    python -m benchmark.reproduce_all --list       # show the stage order
    python -m benchmark.reproduce_all --skip-toucan
"""
from __future__ import annotations

from mcp_shield.paths import ROOT, CACHE_DIR, RESULTS_DIR, TOUCAN_DIR, STAC_DATA, trace
import argparse
import subprocess
import sys
import time


PYTHON = sys.executable

CACHES = [
    ("benchmark.cache_toucan_trajectories", CACHE_DIR / "toucan_natural_trajectories_cache.jsonl"),
    ("benchmark.cache_toucan_constructed", CACHE_DIR / "toucan_constructed_pairs_cache.jsonl"),
]

STAGES = [
    "benchmark.evaluate_agentdojo_v3",
    "benchmark.window_and_session_v3",
    "benchmark.window_sweep_toucan_v3",
    "benchmark.window_sweep_stac_v3",
    "benchmark.window_sweep_synthetic_v3",
    "benchmark.cross_server_latency_v3",
    "benchmark.goal_level_intervals_v3",
    "benchmark.adversarial_robustness_v3",
    "benchmark.paper_tables_v3",
    "benchmark.format_paper_tables",
    "benchmark.format_window_session_tables",
]

TOUCAN_STAGES = {"benchmark.window_sweep_toucan_v3", "benchmark.paper_tables_v3"}


def _toucan_present() -> bool:
    return TOUCAN_DIR.is_dir() and any(TOUCAN_DIR.glob("*/*.parquet"))


def preflight(skip_toucan: bool) -> list[str]:
    """Report inputs that are missing before anything is run."""
    problems = []
    agentdojo = trace("agentdojo_v2_userprompt_traces.jsonl")
    if not agentdojo.is_file():
        problems.append(f"{agentdojo} (committed trace — check out the repository in full)")
    if not STAC_DATA.is_file():
        problems.append(f"{STAC_DATA} (run scripts/fetch_datasets.sh stac)")
    if not skip_toucan and not _toucan_present():
        problems.append(f"{TOUCAN_DIR} (run scripts/fetch_datasets.sh toucan, ~21 GB)")
    return problems


def run(module: str) -> bool:
    start = time.time()
    print(f"==> {module}", flush=True)
    result = subprocess.run([PYTHON, "-m", module], cwd=ROOT, capture_output=True, text=True)
    elapsed = time.time() - start
    if result.returncode != 0:
        print(f"    FAILED after {elapsed:.1f}s\n{result.stderr[-2000:]}", flush=True)
        return False
    print(f"    ok ({elapsed:.1f}s)", flush=True)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="print the stage order and exit")
    parser.add_argument("--skip-toucan", action="store_true",
                        help="skip the two stages that need the 21 GB Toucan corpus")
    args = parser.parse_args()

    if args.list:
        for name, _ in CACHES:
            print(f"cache  {name}")
        for name in STAGES:
            print(f"stage  {name}")
        return 0

    problems = preflight(args.skip_toucan)
    if problems:
        print("Missing inputs:\n  " + "\n  ".join(problems))
        print("\nSee README.md > Getting the datasets.")
        return 2

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    failures = []
    if not args.skip_toucan:
        for module, cache_file in CACHES:
            if cache_file.is_file():
                print(f"==> {module}: cache present, skipping", flush=True)
                continue
            if not run(module):
                failures.append(module)

    for module in STAGES:
        if args.skip_toucan and module in TOUCAN_STAGES:
            print(f"==> {module}: skipped (--skip-toucan)", flush=True)
            continue
        if not run(module):
            failures.append(module)

    if failures:
        print(f"\n{len(failures)} stage(s) failed: {', '.join(failures)}")
        return 1
    print(f"\nAll stages completed. Tables are in {RESULTS_DIR / 'paper_tables_v3.md'}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

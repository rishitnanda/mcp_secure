"""Single source of truth for every filesystem location in this repository.

Nothing else in the codebase should build a repository-relative path by hand.
Import from here instead::

    from mcp_shield.paths import CONFIG_DIR, RESULTS_DIR, STAC_DATA

Every directory can be relocated with an environment variable, so the same
code runs from a checkout, from a container, or against datasets held on a
scratch volume:

===========================  ====================================
variable                     overrides
===========================  ====================================
``MCP_SECURE_ROOT``          repository root
``MCP_SECURE_DATA``          ``data/``
``MCP_SECURE_EXTERNAL``      ``data/external/`` (downloaded corpora)
``MCP_SECURE_CACHE``         ``data/cache/`` (regenerable caches)
``MCP_SECURE_RESULTS``       ``benchmark/results/``
===========================  ====================================
"""
from __future__ import annotations

import os
from pathlib import Path

__all__ = [
    "ROOT", "SRC_DIR", "CONFIG_DIR", "DATA_DIR", "EXTERNAL_DIR", "TRACES_DIR",
    "CACHE_DIR", "SYNTHETIC_DIR", "BENCHMARK_DIR", "RESULTS_DIR", "TESTS_DIR",
    "MOCK_SERVERS_DIR", "OPTIONS_DIR", "TOUCAN_DIR", "STAC_DIR", "STAC_DATA",
    "STAC_TOOLS", "CROSSMCP_DIR", "CROSSMCP_SCENARIOS", "DEFAULT_CONFIG", "DASHBOARD_DIR", "TELEMETRY_DB",
    "config", "result", "trace", "cache",
    "require",
]

_MARKERS = ("pyproject.toml", ".git")


def _discover_root() -> Path:
    """Walk up from this file until a repository marker appears."""
    here = Path(__file__).resolve()
    for candidate in (here, *here.parents):
        if any((candidate / marker).exists() for marker in _MARKERS):
            return candidate
    return Path.cwd()


def _env_dir(name: str, default: Path) -> Path:
    override = os.environ.get(name)
    return Path(override).expanduser().resolve() if override else default


ROOT: Path = _env_dir("MCP_SECURE_ROOT", _discover_root())

SRC_DIR: Path = ROOT / "src"
CONFIG_DIR: Path = ROOT / "config"
BENCHMARK_DIR: Path = ROOT / "benchmark"
TESTS_DIR: Path = ROOT / "tests"
MOCK_SERVERS_DIR: Path = ROOT / "mock_servers"
OPTIONS_DIR: Path = ROOT / "option_implementations"

DATA_DIR: Path = _env_dir("MCP_SECURE_DATA", ROOT / "data")
EXTERNAL_DIR: Path = _env_dir("MCP_SECURE_EXTERNAL", DATA_DIR / "external")
CACHE_DIR: Path = _env_dir("MCP_SECURE_CACHE", DATA_DIR / "cache")
TRACES_DIR: Path = DATA_DIR / "traces"
SYNTHETIC_DIR: Path = DATA_DIR / "synthetic"
RESULTS_DIR: Path = _env_dir("MCP_SECURE_RESULTS", BENCHMARK_DIR / "results")

# ---------------------------------------------------------------- corpora --
# Each is produced by scripts/fetch_datasets.sh; see README.md.
TOUCAN_DIR: Path = EXTERNAL_DIR / "toucan/datasets/Toucan-1.5M"
STAC_DIR: Path = EXTERNAL_DIR / "MultiTurnAgentAttack"
STAC_DATA: Path = STAC_DIR / "data/STAC_benchmark_data.json"
STAC_TOOLS: Path = STAC_DIR / "SHADE_Arena/tools"
# Legacy: read only by evaluate_public_datasets, which is kept because the
# Toucan stages import a helper from it. The corpus itself is not fetched.
CROSSMCP_DIR: Path = EXTERNAL_DIR / "CrossMCP-Bench"
CROSSMCP_SCENARIOS: Path = CROSSMCP_DIR / "data/scenarios.jsonl"

DEFAULT_CONFIG: Path = CONFIG_DIR / "shield_config.json"

# ---------------------------------------------------------------- runtime --
# Shipped with the package, so it resolves from an installed wheel too.
DASHBOARD_DIR: Path = Path(__file__).resolve().parent / "dashboard"
# Overridable with MCP_SHIELD_DB_PATH; gitignored either way.
TELEMETRY_DB: Path = ROOT / "telemetry.db"


def config(name: str) -> Path:
    """Path to a shield config or sequence spec under ``config/``."""
    return CONFIG_DIR / name


def result(name: str) -> Path:
    """Path to a benchmark output; the directory is created on demand."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    return RESULTS_DIR / name


def trace(name: str) -> Path:
    """Path to a committed replay trace under ``data/traces/``."""
    return TRACES_DIR / name


def cache(name: str) -> Path:
    """Path to a regenerable cache under ``data/cache/``."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / name


def require(path: Path, how: str) -> Path:
    """Return ``path``, or raise with the command that produces it."""
    if not path.exists():
        raise FileNotFoundError(
            f"{path} is missing.\nObtain it with:\n    {how}\n"
            "See README.md > Getting the datasets."
        )
    return path

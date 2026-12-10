#!/usr/bin/env bash
# Download the external corpora the evaluation replays, at pinned revisions.
#
#   bash scripts/fetch_datasets.sh all          # everything (~21 GB)
#   bash scripts/fetch_datasets.sh stac         # one corpus
#   bash scripts/fetch_datasets.sh --list
#
# Nothing here is redistributed in this repository; each corpus keeps its own
# upstream licence. Every target is fetched at the exact revision recorded
# below, so a later upstream change cannot silently alter a reported number.
# Pass --latest to take upstream HEAD instead (not what the paper reports).
#
# After each run the script writes <dest>/FETCHED_REVISIONS.json recording what
# was actually obtained, so a reviewer's copy documents itself.
#
# Set MCP_SECURE_EXTERNAL to place the corpora on another volume.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${MCP_SECURE_EXTERNAL:-$ROOT/data/external}"
MANIFEST="$DEST/FETCHED_REVISIONS.json"

# ---------------------------------------------------------------- revisions --
# The revisions the reported results were produced against.
REV_TOUCAN=0df3cf37f2abefb380370cfb02eabea2a35ae782     # HF dataset commit
REV_STAC=ddeede7a0042d108b819e35281135b0b0fabb4de       # git commit, 2026-03-31

LATEST=0

info() { printf '\033[0;34m==>\033[0m %s\n' "$*"; }
skip() { printf '    already present: %s\n' "$*"; }
die()  { printf '\033[0;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

hf_cli() {
  if command -v hf >/dev/null 2>&1; then hf download "$@"
  elif command -v huggingface-cli >/dev/null 2>&1; then huggingface-cli download "$@"
  else die "the Hugging Face CLI is required: pip install -U 'huggingface_hub[cli]'"
  fi
}

hf_get() {  # hf_get <repo> <dir> <revision>
  local repo="$1" dir="$2" rev="$3"
  mkdir -p "$dir"
  if [ "$LATEST" -eq 1 ] || [ "$rev" = main ]; then
    hf_cli "$repo" --repo-type dataset --local-dir "$dir"
  else
    hf_cli "$repo" --repo-type dataset --revision "$rev" --local-dir "$dir"
  fi
}

git_get() {  # git_get <url> <dir> <revision>
  local url="$1" dir="$2" rev="$3"
  command -v git >/dev/null 2>&1 || die "git is required"
  if [ -d "$dir/.git" ]; then skip "$dir"; return; fi
  if [ "$LATEST" -eq 1 ] || [ "$rev" = main ]; then
    git clone --depth 1 "$url" "$dir"
  else
    git clone --filter=blob:none "$url" "$dir"
    git -C "$dir" checkout --quiet "$rev"
  fi
}

record() {  # record <name> <dir> <source> <wanted-rev>
  python3 - "$MANIFEST" "$1" "$2" "$3" "$4" <<'PY'
import json, subprocess, sys, pathlib
manifest, name, directory, source, wanted = sys.argv[1:6]
path = pathlib.Path(manifest)
data = json.loads(path.read_text()) if path.is_file() else {}
actual = wanted
d = pathlib.Path(directory)
if (d / ".git").is_dir():
    actual = subprocess.run(["git", "-C", directory, "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip() or wanted
else:
    for cache in d.rglob(".cache/huggingface/download"):
        meta = next((m for m in cache.rglob("*.metadata")), None)
        if meta:
            first = meta.read_text().splitlines()[:1]
            if first:
                actual = first[0].strip()
            break
# Store the path relative to the destination: an absolute path would carry
# the operator's home directory into a file meant to document the corpora.
try:
    rel = str(pathlib.Path(directory).relative_to(path.parent))
except ValueError:
    rel = pathlib.Path(directory).name
data[name] = {"source": source, "pinned_revision": wanted,
              "fetched_revision": actual, "path": rel}
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(dict(sorted(data.items())), indent=2) + "\n")
print(f"    revision {actual}")
PY
}

fetch_toucan() {        # 21 GB, 1.6M rows — natural benign traffic
  local dir="$DEST/toucan/datasets/Toucan-1.5M"
  info "Toucan-1.5M @ ${REV_TOUCAN:0:12} -> $dir  (~21 GB)"
  if compgen -G "$dir/*/*.parquet" >/dev/null; then skip "$dir";
  else hf_get Agent-Ark/Toucan-1.5M "$dir" "$REV_TOUCAN"; fi
  record toucan "$dir" "hf:Agent-Ark/Toucan-1.5M" "$REV_TOUCAN"
}

fetch_stac() {          # 17 MB — real multi-turn attack traces
  local dir="$DEST/MultiTurnAgentAttack"
  info "STAC (amazon-science/MultiTurnAgentAttack) @ ${REV_STAC:0:12}"
  git_get https://github.com/amazon-science/MultiTurnAgentAttack "$dir" "$REV_STAC"
  record stac "$dir" "git:amazon-science/MultiTurnAgentAttack" "$REV_STAC"
}

usage() {
  cat <<'USAGE'
targets:
  toucan       Toucan-1.5M natural agent traffic      ~21 GB   Hugging Face
  stac         STAC multi-turn attack traces          ~17 MB   GitHub
  core         alias for stac (everything but Toucan)
  all          stac + toucan

The paper evaluates on three corpora. AgentDojo needs no download: its replay
traces are committed under data/traces/. InjecAgent, tau-bench and CrossMCP-Bench
were retired on 2026-12-09 — no reported number depends on them.

options:
  --latest     take upstream HEAD instead of the pinned revisions
USAGE
}

args=()
for arg in "$@"; do
  case "$arg" in
    --latest) LATEST=1 ;;
    *) args+=("$arg") ;;
  esac
done
[ ${#args[@]} -gt 0 ] || { usage; exit 1; }
mkdir -p "$DEST"
for target in "${args[@]}"; do
  case "$target" in
    toucan)     fetch_toucan ;;
    stac)       fetch_stac ;;
    core)       fetch_stac ;;
    all)        fetch_stac; fetch_toucan ;;
    --list|-l|help|--help) usage ;;
    *) die "unknown target: $target (try --list)" ;;
  esac
done
info "done. Destination: $DEST"
[ -f "$MANIFEST" ] && info "revisions recorded in $MANIFEST"

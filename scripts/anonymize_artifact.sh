#!/usr/bin/env bash
# Produce an anonymized copy of the artifact for double-blind review.
#
#   bash scripts/anonymize_artifact.sh [destination] [--force]
#
# Default destination: ../mcp-shield-artifact-anon
#
# The bundle is a snapshot, not a build product: it goes stale the moment the
# repository changes. Refresh it immediately before uploading, with --force to
# replace an existing one (or `make artifact`).
#
# The working repository is never modified. The copy contains the code, the
# configs, the committed traces and the results — no git history, no datasets,
# no paper sources — with every identifying string replaced. The script then
# re-scans the copy and fails loudly if anything identifying survives.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

FORCE=0
DEST=""
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    *)       DEST="$arg" ;;
  esac
done
DEST="${DEST:-$(dirname "$ROOT")/mcp-shield-artifact-anon}"

# Strings that must not appear in the copy. Extend this list, never shorten it.
# Deliberately NOT a generic /home/<user>/ rule: the test fixtures and the
# Toucan evaluation data contain path-traversal payloads such as
# /home/user/.ssh/id_rsa, and rewriting those would change what is being tested.
# Only this machine's actual home directory is scrubbed, below.
PATTERNS='rishit|nanda|iiit|@research\.'

info() { printf '\033[0;34m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[0;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

if [ -e "$DEST" ]; then
  if [ "$FORCE" = "1" ]; then
    # Only ever replace something that looks like one of our own bundles, so a
    # mistyped destination cannot delete an unrelated directory.
    [ -f "$DEST/SPEC.md" ] && [ -d "$DEST/src/mcp_shield" ] \
      || die "$DEST exists but does not look like an artifact bundle — refusing to replace it"
    info "replacing the existing bundle at $DEST"
    rm -rf "$DEST"
  else
    die "$DEST already exists — pass --force to replace it, or name another destination"
  fi
fi

info "exporting tracked and new files to $DEST"
mkdir -p "$DEST"
# Everything git would carry, minus ignored paths: no .git, no data/external,
# no data/cache, no paper/, no venv. This script excludes itself: it is a
# maintenance tool, and it necessarily names the strings it scrubs.
( cd "$ROOT" && git ls-files -co --exclude-standard ) \
  | grep -vE '^(data/external/|data/cache/|ada/|results_ada/|scripts/anonymize_artifact\.sh$)' \
  | while IFS= read -r file; do
      # git lists what the index knows, which includes files deleted in the
      # working tree but not yet staged. Skip those rather than dying on cp.
      [ -f "$ROOT/$file" ] || continue
      mkdir -p "$DEST/$(dirname "$file")"
      cp -p "$ROOT/$file" "$DEST/$file"
    done

info "scrubbing identifying strings"

# scrub <literal-to-find> <sed-expression> : a no-match is not a failure.
scrub() {
  local needle="$1" expr="$2"
  { grep -rl -F "$needle" "$DEST" 2>/dev/null || true; } \
    | xargs -d '\n' -r sed -i "$expr"
}

# 1. Repository URLs -> the anonymized host, filled in once you have the link.
scrub "github.com/rishitnanda/mcp_secure" \
      's|https://github.com/rishitnanda/mcp_secure|ANONYMIZED_ARTIFACT_URL|g'
# 2. Copyright line.
sed -i 's|Copyright (c) 2026 Rishit Nanda|Copyright (c) 2026 The Authors|' "$DEST/LICENSE"
# 3. This machine's absolute paths, captured in recorded tool output. Only the
#    real checkout path and the real home directory are scrubbed, never a
#    generic /home/<user>/: the test fixtures and the Toucan evaluation data
#    contain path-traversal payloads such as /home/user/.ssh/id_rsa, and
#    rewriting those would change what is being tested.
scrub "$ROOT"   "s#$ROOT#/path/to/repo#g"
scrub "$HOME/"  "s#$HOME/#/path/to/home/#g"
# 4. The \rishit{} revision macro: its name is the author's. Renaming it here
#    keeps the artifact blind; renaming it in paper/main.tex would make this a
#    no-op and is the better fix.
scrub '\rishit' 's/\\rishit{/\\revised{/g'
scrub 'rishit'   's/[Rr]ishit/revised/g'
# 5. The clone line in the README, which no longer points anywhere useful.
sed -i 's|^git clone ANONYMIZED_ARTIFACT_URL && cd mcp_secure$|# download and unpack the anonymized artifact, then:\ncd mcp-shield|' \
  "$DEST/README.md" 2>/dev/null || true

info "verifying"
if hits=$(grep -rniE "$PATTERNS" "$DEST" 2>/dev/null); then
  printf '%s\n' "$hits" | head -20
  die "identifying strings survive in $DEST — fix the script before sharing it"
fi

files=$(find "$DEST" -type f | wc -l)
size=$(du -sh "$DEST" | cut -f1)
info "clean: $files files, $size, no identifying strings"
cat <<NOTE

Next:
  1. Host it. Anonymous GitHub (anonymous.4open.science) takes a public repo URL
     and serves an anonymized, history-stripped mirror with an expiry date; it is
     the usual route for a double-blind security venue. OSF and Zenodo both offer
     anonymous view-only links if you would rather not expose a public repo.
  2. Replace ANONYMIZED_ARTIFACT_URL in $DEST with the link you get back.
  3. Replace [anonymous artifact URL] in paper/main.tex, Data Availability.

The git history is NOT included here: it carries author names and dates. If you
host the real repository instead of this copy, anonymize the history too.
NOTE

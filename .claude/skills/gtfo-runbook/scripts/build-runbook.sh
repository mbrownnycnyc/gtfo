#!/usr/bin/env sh
# PowerShell twin: Build-Runbook.ps1 (same directory).
# Build one or more GTFO runbooks (Markdown -> diagrams -> HTML -> PDF -> page QA).
# Usage: build-runbook.sh [--draft] RUNBOOK_GTFO.md [...]
# Env: PYTHON (venv python, default <repo>/.venv/bin/python), PLANTUML_JAR, BROWSER_PATH
set -eu
SELF_DIR=$(dirname -- "$0")
HERE=$(cd -- "$SELF_DIR" && pwd)
REPO_ROOT=$(cd -- "$HERE/../../../.." && pwd)
PY="${PYTHON:-$REPO_ROOT/.venv/bin/python}"
[ -x "$PY" ] || { echo "Python venv not found at $PY (set PYTHON)" >&2; exit 1; }
"$PY" -I -c 'import markdown, pymdownx' 2>/dev/null || { echo "Missing packages: $PY -m pip install -r $HERE/../requirements.txt" >&2; exit 1; }

DRAFT=""
if [ "${1:-}" = "--draft" ]; then DRAFT="--draft"; shift; fi
[ "$#" -gt 0 ] || { echo "usage: build-runbook.sh [--draft] RUNBOOK.md ..." >&2; exit 2; }

for doc in "$@"; do
  set -- "$HERE/build_runbook.py" "$doc"
  [ -n "${PLANTUML_JAR:-}" ] && set -- "$@" --plantuml "$PLANTUML_JAR"
  [ -n "${BROWSER_PATH:-}" ] && set -- "$@" --browser "$BROWSER_PATH"
  [ -n "$DRAFT" ] && set -- "$@" "$DRAFT"
  "$PY" -I "$@"
done

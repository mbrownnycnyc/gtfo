#!/usr/bin/env sh
# PowerShell twin: Analyze-ServiceArchitecture.ps1 (same directory).
# Usage: analyze-service-architecture.sh discover|analyze [options]   (--help lists them)
set -eu
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
exec "${PYTHON:-python3}" -I "$HERE/analyze_service_architecture.py" "$@"

#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
src="${1:-$here/../../../mcp_mikrotik}"
shift || true

exec docker buildx build -f "$src/Dockerfile" "$src" "$@"

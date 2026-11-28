#!/usr/bin/env bash
# ./scripts/build.sh [base-url]
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -gt 1 ]]; then echo "usage: scripts/build.sh [base-url]" >&2; exit 2; fi
python=python3
if [[ -x .venv/bin/python3 ]]; then python=.venv/bin/python3; fi
if ! "$python" -c 'import yaml, jsonschema' 2>/dev/null; then
    [[ -x .venv/bin/python3 ]] || python3 -m venv .venv
    .venv/bin/pip install --quiet pyyaml jsonschema
    python=.venv/bin/python3
fi
if [[ $# == 1 ]]; then set -- --base-url "$1"; fi
exec "$python" service/catalog.py build . "$@"

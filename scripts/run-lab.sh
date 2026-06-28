#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-$ROOT_DIR/.venv}"

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    echo "Missing $VENV_DIR. Run ./scripts/setup-venv.sh first." >&2
    exit 1
fi

cd "$ROOT_DIR"
exec "$VENV_DIR/bin/python" -m flask --app run run \
    --host "${LAB_HOST:-127.0.0.1}" \
    --port "${PORT:-5000}"

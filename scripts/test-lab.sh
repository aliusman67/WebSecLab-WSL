#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-$ROOT_DIR/.venv}"

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    echo "Missing $VENV_DIR. Run ./scripts/setup-venv.sh first." >&2
    exit 1
fi

cd "$ROOT_DIR"
"$VENV_DIR/bin/python" -m pip check
exec "$VENV_DIR/bin/python" -m unittest discover -s tests -v

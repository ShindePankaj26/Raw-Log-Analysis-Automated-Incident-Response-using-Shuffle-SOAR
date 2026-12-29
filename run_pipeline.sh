#!/usr/bin/env bash
# Usage: ./scripts/run_pipeline.sh [logfile]
set -euo pipefail

LOG="$(realpath "${1:-$(dirname "$0")/../logs/auth.log}")"
cd "$(dirname "$0")/.."
[ -f venv/bin/activate ] && source venv/bin/activate

python3 scripts/log_parser.py "$LOG"
python3 scripts/detection_engine.py
python3 scripts/send_to_shuffle.py

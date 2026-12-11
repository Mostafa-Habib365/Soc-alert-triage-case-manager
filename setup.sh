#!/usr/bin/env bash
# One-command setup for the SOC Alert Triage & Incident Case Manager.
#
#   ./setup.sh          venv + packages + database + sample data + tests
#   ./setup.sh --run    the same, then start the Streamlit dashboard
#
# Works in Git Bash on Windows and in bash on macOS/Linux. Safe to re-run:
# the venv, database and sample run are reused if they already exist.
# Needs internet only for `pip install`; the app itself makes no network calls
# (.streamlit/config.toml keeps the dashboard on localhost with no usage stats).
set -euo pipefail
cd "$(dirname "$0")"

SAMPLE_DATA="data/synthetic/synthetic_alerts.csv"
SAMPLE_RUN="sample"

# 1. Python 3.11+ (the first candidate that really runs: on Windows `python3`
#    can be a Microsoft Store placeholder that only prints an install hint)
PY=""
for candidate in ${PYTHON:-} python3 python py; do
    if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
        PY="$candidate"; break
    fi
done
[ -n "$PY" ] || { echo "Python 3.11+ not found. Install it, or set PYTHON=/path/to/python." >&2; exit 1; }

# 2. Virtual environment (.venv/Scripts on Windows, .venv/bin elsewhere)
[ -d .venv ] || { echo "Creating .venv"; "$PY" -m venv .venv; }
if [ -x .venv/Scripts/python.exe ]; then VPY=.venv/Scripts/python.exe; else VPY=.venv/bin/python; fi

# 3. Packages, pinned in requirements.txt, plus this project in editable mode
echo "Installing packages"
"$VPY" -m pip install --quiet --disable-pip-version-check -r requirements.txt
"$VPY" -m pip install --quiet --disable-pip-version-check -e .

# 4. Database (data/soc.db by default; existing data is kept)
"$VPY" -m soc_triage.db.init_db

# 5. Sample synthetic alerts, loaded once
if "$VPY" -c "
import sqlite3, sys
from soc_triage.config import load_config
conn = sqlite3.connect(load_config()['paths']['database'])
sys.exit(0 if conn.execute('SELECT 1 FROM runs WHERE run_id = ?', ('$SAMPLE_RUN',)).fetchone() else 1)
"; then
    echo "Sample data already loaded (run '$SAMPLE_RUN')"
else
    "$VPY" -m soc_triage.ingest.load "$SAMPLE_DATA" --run-id "$SAMPLE_RUN"
fi

# 6. Tests
"$VPY" -m pytest -q

# 7. Dashboard (optional)
if [ "${1:-}" = "--run" ]; then
    APP=""
    for candidate in src/soc_triage/ui/app.py src/soc_triage/app/app.py; do
        if [ -f "$candidate" ]; then APP="$candidate"; break; fi
    done
    [ -n "$APP" ] || { echo "Dashboard (src/soc_triage/ui/app.py) not found; setup is done." >&2; exit 1; }
    echo "Starting the dashboard: open http://localhost:8501 (Ctrl+C stops it)"
    exec "$VPY" -m streamlit run "$APP"
fi

echo
echo "Setup complete. Start the dashboard with:  ./setup.sh --run"

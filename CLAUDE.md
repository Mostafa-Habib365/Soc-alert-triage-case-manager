# Running this project

SOC alert triage dashboard: Python 3.11+, SQLite, Streamlit. Offline, synthetic data only, no API keys.
Run every command from the repo root. On Windows use Git Bash.

## First time

```bash
git clone https://github.com/Mostafa-Habib365/soc-alert-triage-case-manager.git
cd soc-alert-triage-case-manager
./setup.sh
```

## Updating a copy you already have

1. Stop the dashboard if it is running, or Windows will not let the database be renamed.
2. Run `git status`. If there are local changes, show them to the person and ask before going on. Never discard them.
3. Then:

```bash
git switch main
git pull
# Start a clean database and keep the old one under a new name
[ ! -f data/soc.db ] || mv data/soc.db "data/soc_old_$(date +%Y%m%d_%H%M%S).db"
./setup.sh
```

A database from before 23 Dec 2026 still opens, but its old cases stay mixed with the new ones, so start a clean one.
To see old notes and decisions, type the old file's path in "SQLite DB path" in the sidebar.

## Start the dashboard

```bash
./setup.sh --run
```

It installs, runs the tests, then keeps running at <http://localhost:8501>, so start it in the background if you need
the terminal. Stop it with Ctrl+C.

## Check that it works

`./setup.sh` must end with every test passing and "Setup complete". Then in the dashboard:

1. Set "SQLite DB path" to `data/demo.db` (a new, empty database).
2. Upload `data/synthetic/heldout_test_alerts.json` and press **Load uploaded files**: 600 accepted, 0 quarantined.
3. **Alert Queue**: the first row is HO-00036, score 90, P1.
4. **Incident Cases** → **Run alert-to-case correlation**: 35 cases.
5. **Quarantine & Benchmarks** → **Run benchmark now**: `Proposed balanced` has `flagged_f1` 0.6916.

If a number differs, report it. Do not change weights, thresholds, data or tests to make it match.

## Changing code

Follow [CONTRIBUTING.md](CONTRIBUTING.md): a branch and a pull request, never a direct push to `main`.

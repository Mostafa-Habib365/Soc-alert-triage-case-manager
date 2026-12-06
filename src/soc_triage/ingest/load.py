"""Command line: load synthetic alert files into the database as one run.

Owner: Zeyad (Phase 2). Used by setup.sh to load the sample data.

    python -m soc_triage.ingest.load FILE [FILE ...] [--run-id ID] [--db PATH] [--config PATH]

Exit code 0 when every file was read (bad rows are still quarantined), 1 when
any file had to be skipped.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest.batch import ingest_batch


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest synthetic alert files into the SQLite database.")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--db", type=Path, default=None, help="defaults to paths.database in the config")
    args = parser.parse_args(argv)

    cfg = load_config(args.config) if args.config else load_config()
    conn = connect(init_db(args.db or cfg["paths"]["database"]))
    try:
        result = ingest_batch(conn, args.files, cfg, args.run_id)
    finally:
        conn.close()
    print(f"run {result.run_id}: {result.summary()}")
    for name, error in result.errors.items():
        print(f"  skipped {name}: {error}")
    return 1 if result.errors else 0


if __name__ == "__main__":
    raise SystemExit(main())

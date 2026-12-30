"""Create (or reset) the SQLite database from schema.sql.

Owner: Farah (Phase 1)

Usage:
    python -m soc_triage.db.init_db                    # uses paths.database from config/config.yaml
    python -m soc_triage.db.init_db --db data/soc.db
    python -m soc_triage.db.init_db --db data/soc.db --reset
"""

from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path

SCHEMA_VERSION = 1
SCHEMA_PATH = Path(__file__).with_name("schema.sql")

EXPECTED_TABLES = (
    "schema_version",
    "runs",
    "alerts",
    "quarantine",
    "rules",
    "detections",
    "cases",
    "case_alerts",
    "alert_reviews",
    "notes",
    "evidence",
    "audit_log",
)


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open a connection with foreign keys on and rows readable by column name.

    SQLite turns foreign-key checks off for every new connection, so every
    module must open the database through this function.
    """
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    return conn


def _add_alert_severity(conn: sqlite3.Connection) -> None:
    """Upgrade a database made before `alerts.severity` existed (added 23 Dec 2026).

    The column is optional, so the schema version stays 1 and older code can still open the file.
    Rows loaded from JSON get their severity back from `raw`; CSV rows must be loaded again,
    because `raw` holds the CSV line without its header.
    """
    if "severity" in {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}:
        return
    conn.execute(
        "ALTER TABLE alerts ADD COLUMN severity TEXT "
        "CHECK (severity IS NULL OR severity IN ('info', 'low', 'medium', 'high', 'critical'))"
    )
    conn.execute(
        """
        UPDATE alerts SET severity = lower(trim(json_extract(raw, '$.severity')))
        WHERE CASE WHEN json_valid(raw) AND json_type(raw) = 'object'
                   THEN lower(trim(json_extract(raw, '$.severity'))) IN ('info', 'low', 'medium', 'high', 'critical')
                   ELSE 0 END
        """
    )


def _add_alert_technique(conn: sqlite3.Connection) -> None:
    """Upgrade a database made before `alerts.mitre_technique` existed (added 30 Dec 2026)."""
    if "mitre_technique" not in {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}:
        conn.execute("ALTER TABLE alerts ADD COLUMN mitre_technique TEXT")


def init_db(db_path: str | Path, reset: bool = False) -> Path:
    """Create every table, index and trigger. Safe to run more than once.

    reset=True deletes the existing database file first.
    """
    db_path = Path(db_path)
    if db_path != Path(":memory:"):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        if reset and db_path.exists():
            db_path.unlink()

    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = connect(db_path)
    try:
        with conn:
            conn.executescript(schema_sql)
            _add_alert_severity(conn)
            _add_alert_technique(conn)
            row = conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
            if row["v"] is None:
                conn.execute("INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,))
            elif row["v"] != SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database is at schema version {row['v']}, code expects {SCHEMA_VERSION}. "
                    "Run with --reset to rebuild it."
                )
    finally:
        conn.close()
    return db_path


def list_tables(db_path: str | Path) -> list[str]:
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        return [r["name"] for r in rows]
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create the SOC triage SQLite database.")
    parser.add_argument("--db", help="Database file (default: paths.database in the config file)")
    parser.add_argument("--config", default="config/config.yaml", help="Config file path")
    parser.add_argument("--reset", action="store_true", help="Delete the database first")
    args = parser.parse_args(argv)

    db_path = args.db
    if db_path is None:
        from soc_triage.config import load_config

        db_path = load_config(args.config)["paths"]["database"]

    path = init_db(db_path, reset=args.reset)
    tables = list_tables(path)
    print(f"Database ready: {path} ({len(tables)} tables: {', '.join(tables)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

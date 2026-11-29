from pathlib import Path
import sqlite3


def get_connection(db_path: str = "soc_triage.db") -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = "soc_triage.db") -> Path:
    path = Path(db_path)
    conn = get_connection(db_path)
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_host TEXT,
                    username TEXT,
                    severity_score INTEGER DEFAULT 0,
                    reason TEXT DEFAULT '',
                    status TEXT DEFAULT 'new',
                    raw_payload TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'New'
                )
                """
            )
    finally:
        conn.close()
    return path

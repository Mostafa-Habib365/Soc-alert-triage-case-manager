import sqlite3
from pathlib import Path

import pandas as pd
import streamlit as st

from logic import priority

SCHEMA = Path(__file__).resolve().parents[1] / "db" / "schema.sql"
STATUSES = ["New", "Triaged", "Investigating", "Contained", "Closed", "False Positive"]

st.set_page_config(page_title="SOC Dashboard", layout="wide")
if not SCHEMA.exists():
    st.error("schema.sql not found. Do Step 1 (Git > Pull) first.")
    st.stop()

db_path = st.sidebar.text_input("SQLite DB path", "data/soc.db")
Path(db_path).parent.mkdir(parents=True, exist_ok=True)


def run(sql, args=(), write=False):
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            cur = conn.execute(sql, args)
            return [] if write else [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


conn0 = sqlite3.connect(db_path)
conn0.executescript(SCHEMA.read_text(encoding="utf-8"))
conn0.close()

if st.sidebar.button("Load demo data (click once)"):
    run("INSERT OR IGNORE INTO rules (rule_id,name,description,severity) VALUES ('R1','Demo','Demo rule','high')", write=True)
    for i, (h, s) in enumerate([("pc1", 10), ("pc2", 45), ("srv1", 85), ("srv2", 95)], 1):
        run("INSERT OR IGNORE INTO alerts (alert_id,timestamp,source,event_type,host) VALUES (?,?,?,?,?)",
            (f"DEMO{i}", "2026-12-05T10:00:00Z", "auth", "login_failed", h), write=True)
        run("INSERT INTO detections (alert_id,rule_id,score,severity,explanation) "
            "SELECT id,'R1',?,'high','Demo: repeated failed logins' FROM alerts WHERE alert_id=?",
            (s, f"DEMO{i}"), write=True)

st.title("SOC Alert Triage Dashboard")
t1, t2, t3, t4 = st.tabs(["Alert Queue", "Incident Cases", "Case Editor", "Quarantine & Benchmarks"])

df = pd.DataFrame(run(
    "SELECT a.id, a.alert_id, a.timestamp, a.host, a.event_type, COALESCE(MAX(d.score),0) AS score "
    "FROM alerts a LEFT JOIN detections d ON d.alert_id=a.id GROUP BY a.id ORDER BY score DESC"))

with t1:
    if df.empty:
        st.info("No alerts yet. Click 'Load demo data' in the sidebar.")
    else:
        df["priority"] = df["score"].apply(priority)
        pick = st.multiselect("Filter priority", ["P1", "P2", "P3", "P4"])
        st.dataframe(df[df["priority"].isin(pick)] if pick else df, use_container_width=True)
        aid = st.selectbox("Inspect alert (row id)", df["id"])
        st.write("Why it was scored:")
        st.dataframe(pd.DataFrame(run(
            "SELECT rule_id, score, severity, explanation FROM detections WHERE alert_id=?", (aid,))))

with t2:
    st.dataframe(pd.DataFrame(run(
        "SELECT c.id, c.title, c.status, c.severity, COUNT(ca.alert_id) AS alerts "
        "FROM cases c LEFT JOIN case_alerts ca ON ca.case_id=c.id GROUP BY c.id")), use_container_width=True)
    st.info("Automatic alert-to-case grouping will appear here once Student 3 finishes it.")

with t3:
    title = st.text_input("New case title")
    sev = st.selectbox("Severity", ["low", "medium", "high", "critical"])
    if st.button("Create case") and title:
        run("INSERT INTO cases (title, severity) VALUES (?,?)", (title, sev), write=True)
        st.rerun()
    ids = [c["id"] for c in run("SELECT id FROM cases")]
    if ids:
        cid = st.selectbox("Case ID", ids)
        status = st.selectbox("Status", STATUSES)
        note = st.text_area("Analyst note")
        if st.button("Save"):
            run("UPDATE cases SET status=?, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now'), "
                "closed_at=CASE WHEN ? IN ('Closed','False Positive') "
                "THEN strftime('%Y-%m-%dT%H:%M:%SZ','now') END WHERE id=?", (status, status, cid), write=True)
            if note.strip():
                run("INSERT INTO notes (case_id,author,body) VALUES (?,?,?)", (cid, "analyst", note), write=True)
            run("INSERT INTO audit_log (entity_type,entity_id,action,field,new_value,actor) "
                "VALUES ('case',?,'status_change','status',?,'analyst')", (str(cid), status), write=True)
            st.success("Saved")
        st.dataframe(pd.DataFrame(run("SELECT author, body, created_at FROM notes WHERE case_id=?", (cid,))))

with t4:
    q = run("SELECT reason_code, row_number, reason_detail, source_file FROM quarantine")
    st.metric("Quarantined records", len(q))
    st.dataframe(pd.DataFrame(q), use_container_width=True)
    st.info("Student 5's benchmark results will appear here.")

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd
import streamlit as st

from soc_triage.triage.triage_engine import run_method
from soc_triage.cases import (CaseError, add_note, change_status, correlate_alerts_to_cases,
                              create_case, get_case_kill_chain, get_case_timeline, list_cases)
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import generate_synthetic_alerts, ingest_file, write_synthetic_dataset

STATUSES = ["New", "Triaged", "Investigating", "Contained", "Closed", "False Positive"]

st.set_page_config(page_title="SOC Dashboard", layout="wide")
db_path = st.sidebar.text_input("SQLite DB path", "data/soc.db")
init_db(db_path)


def db(fn, *a, **k):
    conn = connect(db_path)
    try:
        return fn(conn, *a, **k)
    finally:
        conn.close()


def q(sql, args=()):
    return db(lambda c: [dict(r) for r in c.execute(sql, args)])


if st.sidebar.button("Load sample data (click once)"):
    with tempfile.TemporaryDirectory() as tmp:
        csv_file = write_synthetic_dataset(
            generate_synthetic_alerts(seed=42, benign_count=40, include_attacks=True), Path(tmp) / "s.csv")
        db(ingest_file, csv_file, load_config(str(ROOT / "config" / "config.yaml")), run_id="dashboard-demo")
    st.sidebar.success("Loaded")

st.title("SOC Alert Triage Dashboard")
t1, t2, t3, t4 = st.tabs(["Alert Queue", "Incident Cases", "Case Editor", "Quarantine & Benchmarks"])
cases = db(list_cases)

with t1:
    alerts = q("SELECT * FROM alerts")
    if not alerts:
        st.info("No alerts yet. Click 'Load sample data' in the sidebar.")
    else:
        cfg = load_config(str(ROOT / "config" / "config.yaml"))
        res = pd.DataFrame(run_method("proposed", alerts, cfg, "balanced"))
        view = res[["rank", "alert_id", "timestamp", "score", "priority", "mitre_technique", "rationale"]]
        pick = st.multiselect("Filter priority", ["P1", "P2", "P3", "P4"])
        st.dataframe(view[view["priority"].isin(pick)] if pick else view, use_container_width=True)
        aid = st.selectbox("Inspect alert", view["alert_id"])
        st.write("Why it was scored:", res[res["alert_id"] == aid].iloc[0]["rationale"])

with t2:
    if st.button("Run alert-to-case correlation"):
        ids = db(correlate_alerts_to_cases)
        st.success(f"{len(ids)} case(s) created or updated")
        st.rerun()
    if not cases:
        st.info("No cases yet. Load sample data, then run correlation.")
    else:
        st.dataframe(pd.DataFrame(cases)[["id", "title", "status", "priority", "alert_count"]],
                     use_container_width=True)
        cid = st.selectbox("Show kill chain and timeline for case", [c["id"] for c in cases])
        kc = db(get_case_kill_chain, cid)
        st.subheader("Kill chain")
        st.write(" → ".join(f"{s['stage']} ({', '.join(s['techniques'])})" for s in kc) or "No techniques mapped")
        st.subheader("Timeline")
        st.dataframe(pd.DataFrame(db(get_case_timeline, cid))[
            ["timestamp", "kind", "stage", "mitre_technique", "summary"]], use_container_width=True)

with t3:
    title = st.text_input("New case title")
    sev = st.selectbox("Severity", ["low", "medium", "high", "critical"])
    if st.button("Create case") and title:
        db(create_case, title, sev, "analyst")
        st.rerun()
    if cases:
        cid3 = st.selectbox("Case ID", [c["id"] for c in cases], key="edit_case")
        status = st.selectbox("Status", STATUSES)
        note = st.text_area("Analyst note")
        if st.button("Save"):
            try:
                db(change_status, cid3, status, "analyst")
                if note.strip():
                    db(add_note, cid3, "analyst", note)
                st.success("Saved")
            except CaseError as e:
                st.error(str(e))
        st.dataframe(pd.DataFrame(q("SELECT author, body, created_at FROM notes WHERE case_id=?", (cid3,))))

with t4:
    quar = q("SELECT reason_code, row_number, reason_detail, source_file FROM quarantine")
    st.metric("Quarantined records", len(quar))
    st.dataframe(pd.DataFrame(quar), use_container_width=True)
    st.subheader("Held-out benchmark summary")
    files = sorted((ROOT / "docs" / "results").glob("heldout_metrics_*.csv"))
    if not files:
        st.info("No heldout_metrics_*.csv found in docs/results.")
    else:
        m = pd.read_csv(files[-1])
        m["name"] = m["method"] + " " + m["profile"].replace("-", "")
        cols = ["flagged_precision", "flagged_recall", "flagged_f1", "flagged_macro_f1", "urgent_recall",
                "top_k_critical_recall", "alert_to_case_reduction_pct", "malicious_coverage"]
        st.caption(f"Source: {files[-1].name}")
        st.dataframe(m[["name"] + cols], use_container_width=True)
        st.bar_chart(m.set_index("name")[["flagged_f1", "urgent_recall", "top_k_critical_recall"]])

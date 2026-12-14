import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd
import streamlit as st

from soc_triage.triage.triage_engine import run_method
from soc_triage.cases import (ALERT_STATUSES, CLASSIFICATIONS, CaseError, add_note, change_status,
                              classification_counts, classify_alert, correlate_alerts_to_cases, create_case,
                              get_case_kill_chain, get_case_timeline, get_review, list_cases, reviews_by_alert_id)
from soc_triage.evaluate import export_case_report
from soc_triage.ingest import filter_options, search_alerts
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
        # Analyst verdicts are stored in SQLite (alert_reviews), so they are still here after a restart.
        reviews = db(reviews_by_alert_id)
        res["classification"] = res["alert_id"].map(
            lambda a: reviews[a]["classification"] if a in reviews else "Needs Review")
        res["status"] = res["alert_id"].map(lambda a: reviews[a]["status"] if a in reviews else "Open")
        counts = db(classification_counts)
        c1, c2, c3 = st.columns(3)
        c1.metric("True Positive", counts["True Positive"])
        c2.metric("False Positive", counts["False Positive"])
        c3.metric("Needs Review", counts["Needs Review"])

        # Search and filters: host / user / date use the ingest search backend (ingest/query.py).
        f1, f2, f3, f4 = st.columns(4)
        text = f1.text_input("Search (any field)")
        host = f2.selectbox("Host", [""] + db(filter_options, "host"))
        user = f3.selectbox("User", [""] + db(filter_options, "user"))
        dates = f4.date_input("Date range", value=())
        g1, g2 = st.columns(2)
        pick = g1.multiselect("Filter priority", ["P1", "P2", "P3", "P4"])
        pick_cls = g2.multiselect("Filter classification", list(CLASSIFICATIONS))
        filters = {"host": host, "user": user}
        if len(dates) == 2:
            filters["since"] = f"{dates[0].isoformat()}T00:00:00Z"
            filters["until"] = f"{dates[1].isoformat()}T23:59:59Z"
        matched = {a["alert_id"] for a in db(search_alerts, text, filters, limit=5000)}
        view = res[res["alert_id"].isin(matched)]
        if pick:
            view = view[view["priority"].isin(pick)]
        if pick_cls:
            view = view[view["classification"].isin(pick_cls)]
        view = view[["rank", "alert_id", "timestamp", "score", "priority", "classification", "status",
                     "mitre_technique", "rationale"]]
        st.caption(f"{len(view)} of {len(res)} alerts")
        st.dataframe(view, use_container_width=True)
        if not view.empty:
            aid = st.selectbox("Inspect alert", view["alert_id"])
            st.write("Why it was scored:", res[res["alert_id"] == aid].iloc[0]["rationale"])
            st.subheader("Analyst review")
            saved = db(get_review, aid) or {}
            with st.form("review_form"):
                cls = st.radio("Classification", CLASSIFICATIONS, horizontal=True,
                               index=CLASSIFICATIONS.index(saved.get("classification", "Needs Review")))
                sevs = ["(keep)", "low", "medium", "high", "critical"]
                sev = st.selectbox("Severity", sevs, index=sevs.index(saved.get("severity") or "(keep)"))
                stat = st.selectbox("Investigation status", ALERT_STATUSES,
                                    index=ALERT_STATUSES.index(saved.get("status", "Open")))
                analyst = st.text_input("Analyst", saved.get("analyst", "analyst"))
                comment = st.text_input("Comment", saved.get("comment") or "")
                if st.form_submit_button("Save review"):
                    try:
                        db(classify_alert, aid, cls, analyst=analyst, status=stat, comment=comment,
                           severity=None if sev == "(keep)" else sev)
                        st.success(f"Saved: {aid} is {cls}")
                        st.rerun()
                    except CaseError as e:
                        st.error(str(e))
            if saved:
                st.caption(f"Last saved {saved['updated_at']} by {saved['analyst']}")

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
        st.subheader("Export case report")
        fmt = st.radio("Format", ["md", "html"], horizontal=True, key="export_fmt")
        if st.button("Export case report"):
            path, digest = db(export_case_report, cid, fmt, out_dir=str(ROOT / "exports" / "reports"),
                              actor="analyst")
            st.success(f"Wrote {path.name} (SHA-256 {digest[:12]}…), recorded in the audit log")
            st.download_button("Download report", path.read_bytes(), file_name=path.name,
                               mime="text/markdown" if fmt == "md" else "text/html")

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

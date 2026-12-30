import hashlib
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd
import streamlit as st

from soc_triage.triage import run_method, save_verdicts
from soc_triage.triage.cli import read_alert_file
from soc_triage.cases import (ALERT_STATUSES, CLASSIFICATIONS, CaseError, add_note, change_status,
                              classification_counts, classify_alert, correlate_alerts_to_cases, create_case,
                              get_case_kill_chain, get_case_timeline, get_review, list_cases, reviews_by_alert_id)
from soc_triage.evaluate import evaluate_heldout, export_case_report
from soc_triage.ingest import filter_options, ingest_batch, search_alerts
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import generate_synthetic_alerts, ingest_file, write_synthetic_dataset

STATUSES = ["New", "Triaged", "Investigating", "Contained", "Closed", "False Positive"]


def app_config():
    """Team config with an absolute IOC path, so scores do not depend on the folder the app starts from."""
    cfg = load_config(str(ROOT / "config" / "config.yaml"))
    cfg["paths"]["ioc_file"] = str(ROOT / cfg["paths"]["ioc_file"])
    return cfg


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
        db(ingest_file, csv_file, app_config(), run_id="dashboard-demo")
    st.sidebar.success("Loaded")

uploads = st.sidebar.file_uploader("Upload alert files (CSV or JSON)", type=["csv", "json", "jsonl"],
                                   accept_multiple_files=True)
if uploads and st.sidebar.button("Load uploaded files"):
    batch = db(ingest_batch, uploads, app_config())
    st.sidebar.success(batch.summary())
    for name, error in batch.errors.items():
        st.sidebar.error(f"{name}: {error}")

st.title("SOC Alert Triage Dashboard")
t1, t2, t3, t4 = st.tabs(["Alert Queue", "Incident Cases", "Case Editor", "Quarantine & Benchmarks"])
cases = db(list_cases)

with t1:
    alerts = q("SELECT * FROM alerts")
    if not alerts:
        st.info("No alerts yet. Click 'Load sample data' in the sidebar.")
    else:
        cfg = app_config()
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
        # Cases are built from the same triage verdicts as the Alert Queue, as in the benchmark.
        rows = q("SELECT * FROM alerts")
        if rows:
            db(save_verdicts, run_method("proposed", rows, app_config(), "balanced"))
        ids = db(correlate_alerts_to_cases, triaged_only=True)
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
    # Alerts that all carry a known answer (label) can be benchmarked too, e.g. an outside data set.
    loaded = q("SELECT * FROM alerts")
    if {a["label"] for a in loaded} == {"benign", "malicious"} and st.button("Run benchmark on loaded alerts"):
        started = datetime.now(UTC)
        bench_rows, _ = evaluate_heldout(loaded, app_config())
        st.session_state["bench"] = (
            pd.DataFrame(bench_rows),
            f"Live run {started:%Y-%m-%d %H:%M:%S} UTC on the {len(loaded)} loaded alerts, "
            f"{(datetime.now(UTC) - started).total_seconds():.1f} s for all methods")
    if st.button("Run benchmark now"):
        held = ROOT / "data" / "synthetic" / "heldout_test_alerts.json"
        bench_cfg = app_config()
        bench_alerts, _ = read_alert_file(held, bench_cfg)
        started = datetime.now(UTC)
        bench_rows, _ = evaluate_heldout(bench_alerts, bench_cfg)
        st.session_state["bench"] = (
            pd.DataFrame(bench_rows),
            f"Live run {started:%Y-%m-%d %H:%M:%S} UTC on {held.name}: {len(bench_alerts)} alerts, "
            f"SHA-256 {hashlib.sha256(held.read_bytes()).hexdigest()[:12]}…, "
            f"{(datetime.now(UTC) - started).total_seconds():.1f} s for all methods")
    files = sorted((ROOT / "docs" / "results").glob("heldout_metrics_*.csv"))
    if "bench" not in st.session_state and not files:
        st.info("No heldout_metrics_*.csv found in docs/results.")
    else:
        m, source = (st.session_state["bench"] if "bench" in st.session_state
                     else (pd.read_csv(files[-1]), f"Saved run: {files[-1].name}"))
        m = m.copy()
        m["accuracy"] = (m["flagged_tp"] + m["flagged_tn"]) / m["alerts"]
        m["false_positive_rate"] = m["flagged_fp"] / m["benign"]
        m["false_negative_rate"] = m["flagged_fn"] / m["malicious"]
        m["name"] = m["method"] + " " + m["profile"].replace("-", "")
        cols = ["accuracy", "false_positive_rate", "false_negative_rate", "flagged_precision",
                "flagged_recall", "flagged_f1", "flagged_macro_f1", "urgent_recall", "top_k_critical_recall",
                "alert_to_case_reduction_pct", "malicious_coverage", "runtime_ms"]
        st.caption(source)
        st.dataframe(m[["name"] + cols], use_container_width=True)
        st.bar_chart(m.set_index("name")[["flagged_f1", "urgent_recall", "top_k_critical_recall"]], stack=False)

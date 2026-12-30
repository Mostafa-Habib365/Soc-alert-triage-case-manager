import hashlib
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

import altair as alt  # ships with Streamlit, no extra dependency
import pandas as pd
import streamlit as st

from soc_triage.triage import run_method, save_verdicts
from soc_triage.triage.cli import read_alert_file
from soc_triage.cases import (ALERT_STATUSES, CLASSIFICATIONS, CaseError, add_note, change_status,
                              classification_counts, classify_alert, correlate_alerts_to_cases, create_case,
                              get_case_kill_chain, get_case_timeline, get_review, list_cases, reviews_by_alert_id)
from soc_triage.cases.correlation import TECHNIQUE_TO_KILL_CHAIN
from soc_triage.evaluate import evaluate_heldout, export_case_report
from soc_triage.ingest import filter_options, ingest_batch, search_alerts
from soc_triage.config import load_config
from soc_triage.db.init_db import connect, init_db
from soc_triage.ingest import generate_synthetic_alerts, ingest_file, write_synthetic_dataset

STATUSES = ["New", "Triaged", "Investigating", "Contained", "Closed", "False Positive"]

# Presentation only: colours and names used to display priorities. Thresholds live in config/config.yaml.
PRIORITY_COLOURS = {"P1": "#ff4d4f", "P2": "#ff8a3d", "P3": "#f5c542", "P4": "#8b93a7"}
PRIORITY_BADGES = {"P1": "red", "P2": "orange", "P3": "yellow", "P4": "gray"}
PRIORITY_NAMES = {"P1": "Critical", "P2": "High", "P3": "Medium", "P4": "Low"}
KILL_CHAIN_STAGES = [stage for _, stage in sorted({(o, s) for o, s, _ in TECHNIQUE_TO_KILL_CHAIN.values()})]
COMPONENT_NAMES = {"severity": "Sensor severity", "asset_criticality": "Asset criticality", "ioc": "IOC match",
                   "burst": "Burst / repetition", "mitre": "MITRE technique"}


def app_config():
    """Team config with an absolute IOC path, so scores do not depend on the folder the app starts from."""
    cfg = load_config(str(ROOT / "config" / "config.yaml"))
    cfg["paths"]["ioc_file"] = str(ROOT / cfg["paths"]["ioc_file"])
    return cfg


def priority_style(value) -> str:
    """Colour a priority cell ("P1" or "P1-Critical") in a pandas Styler."""
    colour = PRIORITY_COLOURS.get(str(value)[:2])
    return f"color: {colour}; font-weight: 700" if colour else ""


def table_pick(event, frame: pd.DataFrame, column: str, state_key: str) -> None:
    """When a table row is clicked, point the matching selectbox (state_key) at that row."""
    rows = getattr(getattr(event, "selection", None), "rows", None) or []
    if rows and rows[0] < len(frame):
        picked = frame.iloc[rows[0]][column]
        if st.session_state.get(f"_{state_key}_last") != picked:
            st.session_state[f"_{state_key}_last"] = picked
            st.session_state[state_key] = picked


# No page_icon: Streamlit fetches icon favicons from the internet, which the offline rule forbids.
st.set_page_config(page_title="SOC Dashboard", layout="wide")

with st.sidebar:
    st.title(":material/shield: SOC Triage")
    st.caption("Offline · runs on this computer")
    st.subheader("Database")
    db_path = st.text_input("SQLite DB path", "data/soc.db",
                            help="Type another file name to start a separate, empty database.")
init_db(db_path)


def db(fn, *a, **k):
    conn = connect(db_path)
    try:
        return fn(conn, *a, **k)
    finally:
        conn.close()


def q(sql, args=()):
    return db(lambda c: [dict(r) for r in c.execute(sql, args)])


with st.sidebar:
    st.subheader("Load alerts")
    if st.button("Load sample data (click once)", icon=":material/dataset:", width="stretch"):
        with tempfile.TemporaryDirectory() as tmp:
            csv_file = write_synthetic_dataset(
                generate_synthetic_alerts(seed=42, benign_count=40, include_attacks=True), Path(tmp) / "s.csv")
            db(ingest_file, csv_file, app_config(), run_id="dashboard-demo")
        st.success("Loaded")

    uploads = st.file_uploader("Upload alert files (CSV or JSON)", type=["csv", "json", "jsonl"],
                               accept_multiple_files=True)
    if uploads and st.button("Load uploaded files", type="primary", icon=":material/upload:", width="stretch"):
        batch = db(ingest_batch, uploads, app_config())
        st.success(batch.summary())
        for name, error in batch.errors.items():
            st.error(f"{name}: {error}")

alerts = q("SELECT * FROM alerts")
cases = db(list_cases)
with st.sidebar:
    st.divider()
    st.caption(f"{len(alerts)} alerts · {len(cases)} cases in `{db_path}`")

st.title("SOC Alert Triage Dashboard")
st.caption("Explainable scoring (Balanced profile) · alert-to-case correlation · analyst review and audit trail")
t1, t2, t3, t4 = st.tabs([":material/list_alt: Alert Queue", ":material/hub: Incident Cases",
                          ":material/edit_note: Case Editor", ":material/monitoring: Quarantine & Benchmarks"])

with t1:
    if not alerts:
        st.info("No alerts yet. Click 'Load sample data' in the sidebar.", icon=":material/info:")
    else:
        cfg = app_config()
        res = pd.DataFrame(run_method("proposed", alerts, cfg, "balanced"))
        # Analyst verdicts are stored in SQLite (alert_reviews), so they are still here after a restart.
        reviews = db(reviews_by_alert_id)
        res["classification"] = res["alert_id"].map(
            lambda a: reviews[a]["classification"] if a in reviews else "Needs Review")
        res["status"] = res["alert_id"].map(lambda a: reviews[a]["status"] if a in reviews else "Open")
        counts = db(classification_counts)
        k = st.columns(6)
        k[0].metric("Alerts", len(res), border=True)
        k[1].metric("P1 Critical", int((res["priority"] == "P1").sum()), border=True)
        k[2].metric("P2 High", int((res["priority"] == "P2").sum()), border=True)
        k[3].metric("True Positive", counts["True Positive"], border=True)
        k[4].metric("False Positive", counts["False Positive"], border=True)
        k[5].metric("Needs Review", counts["Needs Review"], border=True)

        # Search and filters: host / user / date use the ingest search backend (ingest/query.py).
        with st.expander("Search and filters", expanded=True, icon=":material/filter_list:"):
            f1, f2, f3, f4 = st.columns(4)
            text = f1.text_input("Search (any field)", placeholder="alert ID, host, IP, process…")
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
                     "mitre_technique", "rationale"]].reset_index(drop=True)
        st.caption(f"{len(view)} of {len(res)} alerts · click a row to inspect it")
        event = st.dataframe(
            view.style.map(priority_style, subset=["priority"]), width="stretch", height=420, hide_index=True,
            key="queue_table", on_select="rerun", selection_mode="single-row",
            column_config={
                "rank": st.column_config.NumberColumn("Rank", width="small"),
                "alert_id": st.column_config.TextColumn("Alert", width="small"),
                "timestamp": st.column_config.TextColumn("Time (UTC)"),
                "score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%.1f"),
                "priority": st.column_config.TextColumn("Priority", width="small"),
                "classification": st.column_config.TextColumn("Verdict"),
                "status": st.column_config.TextColumn("Status"),
                "mitre_technique": st.column_config.TextColumn("MITRE", width="small"),
                "rationale": st.column_config.TextColumn("Why it was scored", width="large"),
            })
        if not view.empty:
            table_pick(event, view, "alert_id", "inspect_alert")
            ids = list(view["alert_id"])
            if st.session_state.get("inspect_alert") not in ids:
                st.session_state.pop("inspect_alert", None)
            aid = st.selectbox("Inspect alert", ids, key="inspect_alert")
            row = res[res["alert_id"] == aid].iloc[0]
            raw = next(a for a in alerts if a["alert_id"] == aid)
            left, right = st.columns([3, 2], gap="large")
            with left.container(border=True):
                head = st.columns([3, 1])
                with head[0]:
                    st.subheader(aid)
                    p = row["priority"]
                    st.badge(row["priority_label"], color=PRIORITY_BADGES.get(p, "gray"))
                head[1].metric("Score", f"{row['score']:g}/100")
                facts = [("Time", raw["timestamp"]), ("Host", raw["host"]), ("User", raw["user"]),
                         ("Source", raw["source"]), ("Event", raw["event_type"]), ("Process", raw["process"]),
                         ("From → to", f"{raw['src_ip']} → {raw['dst_ip']}:{raw['dst_port']}"
                          if raw["src_ip"] or raw["dst_ip"] else None), ("MITRE", row["mitre_technique"])]
                shown = [(k_, v) for k_, v in facts if v not in (None, "", "None")]
                grid = st.columns(2)
                for i, (k_, v) in enumerate(shown):
                    grid[i % 2].markdown(f"**{k_}:** `{v}`")
                st.markdown("**Score breakdown**")
                for name, part in (row["components"] or {}).items():
                    share = part["points"] / part["max"] if part["max"] else 0.0
                    st.progress(min(max(share, 0.0), 1.0),
                                text=f"{COMPONENT_NAMES.get(name, name)}: +{part['points']:g}/{part['max']}"
                                     f" · {part['detail']}")
            with right:
                st.subheader("Analyst review")
                saved = db(get_review, aid) or {}
                with st.form("review_form"):
                    cls = st.radio("Classification", CLASSIFICATIONS, horizontal=True,
                                   index=CLASSIFICATIONS.index(saved.get("classification", "Needs Review")))
                    sevs = ["(keep)", "low", "medium", "high", "critical"]
                    r1, r2 = st.columns(2)
                    sev = r1.selectbox("Severity", sevs, index=sevs.index(saved.get("severity") or "(keep)"))
                    stat = r2.selectbox("Investigation status", ALERT_STATUSES,
                                        index=ALERT_STATUSES.index(saved.get("status", "Open")))
                    analyst = st.text_input("Analyst", saved.get("analyst", "analyst"))
                    comment = st.text_input("Comment", saved.get("comment") or "")
                    if st.form_submit_button("Save review", type="primary", icon=":material/save:"):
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
    top = st.columns([2, 5], vertical_alignment="center")
    if top[0].button("Run alert-to-case correlation", type="primary", icon=":material/hub:"):
        # Cases are built from the same triage verdicts as the Alert Queue, as in the benchmark.
        rows = q("SELECT * FROM alerts")
        if rows:
            db(save_verdicts, run_method("proposed", rows, app_config(), "balanced"))
        ids = db(correlate_alerts_to_cases, triaged_only=True)
        st.success(f"{len(ids)} case(s) created or updated")
        st.rerun()
    top[1].caption("Groups the triaged alerts (P1–P3) into incidents by host and time window.")
    if not cases:
        st.info("No cases yet. Load sample data, then run correlation.", icon=":material/info:")
    else:
        frame = pd.DataFrame(cases)
        open_cases = int((~frame["status"].isin(["Closed", "False Positive"])).sum())
        urgent = int(frame["priority"].str[:2].isin(["P1", "P2"]).sum())
        k = st.columns(4)
        k[0].metric("Cases", len(frame), border=True)
        k[1].metric("Open cases", open_cases, border=True)
        k[2].metric("P1–P2 cases", urgent, border=True)
        k[3].metric("Alerts in cases", int(frame["alert_count"].sum()), border=True)
        table = frame[["id", "priority", "title", "status", "alert_count"]].reset_index(drop=True)
        event = st.dataframe(
            table.style.map(priority_style, subset=["priority"]), width="stretch", hide_index=True,
            key="case_table", on_select="rerun", selection_mode="single-row",
            column_config={"id": st.column_config.NumberColumn("Case", width="small"),
                           "priority": st.column_config.TextColumn("Priority", width="small"),
                           "title": st.column_config.TextColumn("Title", width="large"),
                           "status": st.column_config.TextColumn("Status", width="small"),
                           "alert_count": st.column_config.NumberColumn("Alerts", width="small")})
        table_pick(event, table, "id", "case_view")
        case_ids = [c["id"] for c in cases]
        if st.session_state.get("case_view") not in case_ids:
            st.session_state.pop("case_view", None)
        cid = st.selectbox("Show kill chain and timeline for case", case_ids, key="case_view",
                           format_func=lambda i: next(f"#{c['id']}  {c['title']}" for c in cases if c["id"] == i))
        kc = db(get_case_kill_chain, cid)
        seen = {s["stage"]: s["techniques"] for s in kc}
        with st.container(border=True):
            st.subheader("Kill chain")
            st.caption(next(c["summary"] for c in cases if c["id"] == cid) or "")
            with st.container(horizontal=True, gap="small"):
                for stage in KILL_CHAIN_STAGES:
                    if stage in seen:
                        st.badge(f"{stage} · {', '.join(seen[stage])}", icon=":material/check_circle:", color="red")
                    else:
                        st.badge(stage, color="gray")
            if not kc:
                st.caption("No techniques mapped")
        st.subheader("Timeline")
        timeline = pd.DataFrame(db(get_case_timeline, cid))
        if not timeline.empty:
            timeline["time"] = pd.to_datetime(timeline["timestamp"], utc=True, errors="coerce")
            # Plot the alerts only: they carry the attack's own times. Detection and case events are stamped
            # when triage or the analyst acted, so they stay in the table below.
            attack = timeline[timeline["kind"] == "alert"].dropna(subset=["time"])
            stages = [s for s in KILL_CHAIN_STAGES if s in set(attack["stage"])] + sorted(
                set(attack["stage"]) - set(KILL_CHAIN_STAGES))
            chart = alt.Chart(attack, height=max(140, 48 * len(stages) + 70)).mark_circle(
                size=160, opacity=0.9).encode(
                x=alt.X("time:T", title="Time (UTC)", scale=alt.Scale(type="utc"),
                      axis=alt.Axis(format="%d %b %H:%M:%S", labelOverlap=True)),
                y=alt.Y("stage:N", title=None, sort=stages, axis=alt.Axis(labelLimit=260)),
                color=alt.Color("severity:N", title="Severity",
                                scale=alt.Scale(domain=["low", "medium", "high", "critical"],
                                                range=["#8b93a7", "#f5c542", "#ff8a3d", "#ff4d4f"])),
                tooltip=["timestamp", "stage", "mitre_technique", "severity", "summary"])
            if attack.empty:
                st.caption("No alerts with a timestamp in this case.")
            else:
                st.altair_chart(chart, width="stretch")
            with st.expander("Timeline events", icon=":material/table_rows:"):
                st.dataframe(timeline[["timestamp", "kind", "stage", "mitre_technique", "summary"]],
                             width="stretch", hide_index=True)
        with st.container(border=True):
            st.subheader("Export case report")
            fmt = st.radio("Format", ["md", "html"], horizontal=True, key="export_fmt")
            if st.button("Export case report", icon=":material/description:"):
                path, digest = db(export_case_report, cid, fmt, out_dir=str(ROOT / "exports" / "reports"),
                                  actor="analyst")
                st.success(f"Wrote {path.name} (SHA-256 {digest[:12]}…), recorded in the audit log")
                st.download_button("Download report", path.read_bytes(), file_name=path.name,
                                   mime="text/markdown" if fmt == "md" else "text/html",
                                   icon=":material/download:")

with t3:
    left, right = st.columns(2, gap="large")
    with left.container(border=True):
        st.subheader("Create a case")
        title = st.text_input("New case title")
        sev = st.selectbox("Severity", ["low", "medium", "high", "critical"])
        if st.button("Create case", icon=":material/add:") and title:
            db(create_case, title, sev, "analyst")
            st.rerun()
    with right.container(border=True):
        st.subheader("Update a case")
        if not cases:
            st.caption("No cases yet. Create one, or run correlation in Incident Cases.")
        else:
            cid3 = st.selectbox("Case ID", [c["id"] for c in cases], key="edit_case",
                                format_func=lambda i: next(f"#{c['id']}  {c['title']}" for c in cases
                                                           if c["id"] == i))
            current = next(c["status"] for c in cases if c["id"] == cid3)
            st.caption(f"Current status: **{current}**")
            status = st.selectbox("Status", STATUSES, index=STATUSES.index(current) if current in STATUSES else 0)
            note = st.text_area("Analyst note")
            if st.button("Save", type="primary", icon=":material/save:"):
                try:
                    db(change_status, cid3, status, "analyst")
                    if note.strip():
                        db(add_note, cid3, "analyst", note)
                    st.success("Saved")
                except CaseError as e:
                    st.error(str(e))
    if cases:
        st.subheader("Notes")
        notes = pd.DataFrame(q("SELECT author, body, created_at FROM notes WHERE case_id=?", (cid3,)))
        if notes.empty:
            st.caption("No notes on this case yet.")
        else:
            st.dataframe(notes, width="stretch", hide_index=True,
                         column_config={"author": "Author", "body": st.column_config.TextColumn("Note", width="large"),
                                        "created_at": "Added (UTC)"})

with t4:
    quar = q("SELECT reason_code, row_number, reason_detail, source_file FROM quarantine")
    st.subheader("Quarantine")
    qa, qb = st.columns([1, 3], gap="large")
    qa.metric("Quarantined records", len(quar), border=True)
    if quar:
        reasons = pd.DataFrame(quar)["reason_code"].value_counts().rename_axis("reason").reset_index(name="rows")
        with qb:
            st.bar_chart(reasons, x="reason", y="rows", horizontal=True, height=200, x_label="rows",
                         y_label="")
        st.dataframe(pd.DataFrame(quar), width="stretch", hide_index=True)
    else:
        qb.caption("Nothing quarantined: every loaded row passed validation.")

    st.divider()
    st.subheader("Held-out benchmark summary")
    # Alerts that all carry a known answer (label) can be benchmarked too, e.g. an outside data set.
    loaded = q("SELECT * FROM alerts")
    if {a["label"] for a in loaded} == {"benign", "malicious"} and st.button(
            "Run benchmark on loaded alerts", type="primary", icon=":material/play_arrow:"):
        started = datetime.now(UTC)
        bench_rows, _ = evaluate_heldout(loaded, app_config())
        st.session_state["bench"] = (
            pd.DataFrame(bench_rows),
            f"Live run {started:%Y-%m-%d %H:%M:%S} UTC on the {len(loaded)} loaded alerts, "
            f"{(datetime.now(UTC) - started).total_seconds():.1f} s for all methods")
    if st.button("Run benchmark now", icon=":material/play_arrow:"):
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
        st.info("No heldout_metrics_*.csv found in docs/results.", icon=":material/info:")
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
        best = m[m["name"] == "Proposed balanced"]
        if not best.empty:
            b = best.iloc[0]
            k = st.columns(4)
            k[0].metric("Flagged F1 (Balanced)", f"{b['flagged_f1']:.4f}", border=True)
            k[1].metric("Macro-F1 (Balanced)", f"{b['flagged_macro_f1']:.4f}", border=True)
            k[2].metric("Urgent recall (Balanced)", f"{b['urgent_recall']:.3f}", border=True)
            k[3].metric("Alert-to-case reduction", f"{b['alert_to_case_reduction_pct']:.1f}%", border=True)
        ratio = {c: st.column_config.NumberColumn(c.replace("_", " "), format="%.4f") for c in cols}
        ratio["alert_to_case_reduction_pct"] = st.column_config.NumberColumn("case reduction %", format="%.1f")
        ratio["runtime_ms"] = st.column_config.NumberColumn("runtime ms", format="%.1f")
        ratio["name"] = st.column_config.TextColumn("method", width="medium")
        st.dataframe(m[["name"] + cols], width="stretch", hide_index=True, column_config=ratio)
        long = m.melt(id_vars="name", value_vars=["flagged_f1", "urgent_recall", "top_k_critical_recall"],
                      var_name="metric", value_name="value")
        st.altair_chart(alt.Chart(long).mark_bar().encode(
            x=alt.X("name:N", title=None, sort=list(m["name"]), axis=alt.Axis(labelAngle=0, labelLimit=220)),
            xOffset="metric:N",
            y=alt.Y("value:Q", title=None, scale=alt.Scale(domain=[0, 1])),
            color=alt.Color("metric:N", title=None),
            tooltip=["name", "metric", alt.Tooltip("value:Q", format=".4f")]), width="stretch")

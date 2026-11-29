import pandas as pd
import streamlit as st

from soc_triage.db import get_connection

st.header("Case View")
db_path = st.session_state.get("db_path", "soc_triage.db")

conn = get_connection(db_path)
try:
    cases_df = pd.read_sql_query("SELECT * FROM cases ORDER BY id DESC", conn)
finally:
    conn.close()

st.caption(f"Connected to `{db_path}` — {len(cases_df)} case(s) in database.")
st.dataframe(cases_df, use_container_width=True)

selected_state = st.selectbox(
    "Target Case State (Phase 1 preview)",
    ["New", "Triaged", "Investigating", "Contained", "Closed", "Closed as False Positive"],
)
st.info(f"Selected state: {selected_state}. Persistence and audit logging will connect in later phases.")

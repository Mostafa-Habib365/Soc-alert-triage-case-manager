import pandas as pd
import streamlit as st

from soc_triage.db import get_connection

st.header("Alert Queue")
db_path = st.session_state.get("db_path", "soc_triage.db")

conn = get_connection(db_path)
try:
    df = pd.read_sql_query("SELECT * FROM alerts ORDER BY id DESC", conn)
finally:
    conn.close()

st.caption(f"Connected to `{db_path}` — {len(df)} alert(s) in database.")
st.dataframe(df, use_container_width=True)

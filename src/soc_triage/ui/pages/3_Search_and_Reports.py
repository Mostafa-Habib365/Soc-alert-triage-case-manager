import pandas as pd
import streamlit as st

from soc_triage.db import get_connection

st.header("Search and Reports")
db_path = st.session_state.get("db_path", "soc_triage.db")

search_term = st.text_input("Search alerts", placeholder="Enter host, username, or keyword...")

conn = get_connection(db_path)
try:
    if search_term.strip():
        like_pattern = f"%{search_term.strip()}%"
        results_df = pd.read_sql_query(
            """
            SELECT * FROM alerts
            WHERE source_host LIKE ? OR username LIKE ? OR reason LIKE ? OR raw_payload LIKE ?
            ORDER BY id DESC
            """,
            conn,
            params=(like_pattern, like_pattern, like_pattern, like_pattern),
        )
    else:
        results_df = pd.read_sql_query("SELECT * FROM alerts ORDER BY id DESC", conn)
finally:
    conn.close()

st.dataframe(results_df, use_container_width=True)

export_format = st.selectbox("Report Format", ["CSV", "JSON", "Markdown", "HTML"])
st.download_button(
    label=f"Download {export_format} Snapshot",
    data=results_df.to_csv(index=False).encode("utf-8"),
    file_name="alerts_snapshot.csv",
    mime="text/csv",
)

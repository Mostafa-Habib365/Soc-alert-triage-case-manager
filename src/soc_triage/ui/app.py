import streamlit as st

from soc_triage.db import init_db

st.set_page_config(page_title="SOC Triage & Case Manager", layout="wide")

db_path = st.sidebar.text_input("SQLite DB Path", value="soc_triage.db")
st.session_state["db_path"] = db_path
init_db(db_path)

st.title("SOC Alert Triage & Incident Case Manager")
st.write(
    "Phase 1 dashboard wired to SQLite. Use the sidebar to open "
    "**Alert Queue**, **Case View**, or **Search and Reports**."
)

import os
import sys

import pandas as pd
import streamlit as st

# src folder ko path me jodo, taaki database.py import ho sake
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))
from database import get_connection

st.set_page_config(page_title="Log Analyzer + IDS", page_icon="🛡️", layout="wide")
st.title("🛡️ Log Analyzer + Intrusion Detection Dashboard")

# Database se data padho
conn = get_connection()
events = pd.read_sql_query("SELECT * FROM events", conn)
alerts = pd.read_sql_query("SELECT * FROM alerts", conn)
conn.close()

# Upar ke 4 summary cards
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Events", len(events))
col2.metric("Failed Logins", int((events["status"] == "Failed").sum()))
col3.metric("Successful Logins", int((events["status"] == "Accepted").sum()))
col4.metric("Alerts", len(alerts))

# Alerts table
st.subheader("🚨 Alerts")
if alerts.empty:
    st.success("Koi suspicious activity nahi mili.")
else:
    st.dataframe(alerts, width="stretch")

# Charts
left, right = st.columns(2)

with left:
    st.subheader("Failed logins per IP")
    failed = events[events["status"] == "Failed"]
    st.bar_chart(failed.groupby("ip").size())

with right:
    st.subheader("Login status")
    st.bar_chart(events.groupby("status").size())

# Raw events
st.subheader("All Events")
st.dataframe(events, width="stretch")
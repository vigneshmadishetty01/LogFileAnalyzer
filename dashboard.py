import streamlit as st
import pandas as pd
from pathlib import Path
import subprocess
from datetime import datetime, timedelta

OUTPUT = Path("output")

st.set_page_config(page_title="IT Ops AIOps Dashboard", layout="wide")

# --------------------------------------------------
# Light theme
# --------------------------------------------------
st.markdown("""
<style>
.stMetric { background:#f9fafb; padding:16px; border-radius:12px; }
[data-testid="stSidebar"] { background:#f3f4f6; }
</style>
""", unsafe_allow_html=True)

# --------------------------------------------------
# Utilities
# --------------------------------------------------
def load(path, cols=None):
    return pd.read_csv(path) if path.exists() else pd.DataFrame(columns=cols or [])

# --------------------------------------------------
# Sidebar
# --------------------------------------------------
st.sidebar.title("⚙️ Controls")

time_range = st.sidebar.selectbox(
    "Time Range", ["Last 5 min", "Last 1 hr", "Last 24 hr"]
)

if st.sidebar.button("▶ Run Analyzer"):
    subprocess.run(["python", "analyzer.py"], shell=True)
    st.success("Analyzer executed")

# --------------------------------------------------
# Header
# --------------------------------------------------
st.title("📊 IT Operations AIOps Dashboard")

# --------------------------------------------------
# Load data
# --------------------------------------------------
errors = load(OUTPUT / "error_summary.csv", ["Error Code", "Count"])
anomalies = load(OUTPUT / "anomalies_detected.csv")
attacks = load(OUTPUT / "ddos_attacks_detected.csv")
root = load(OUTPUT / "root_cause_analysis.csv")
pred = (OUTPUT / "prediction.txt").read_text() if (OUTPUT / "prediction.txt").exists() else ""
alerts = (OUTPUT / "alerts.txt").read_text().splitlines() if (OUTPUT / "alerts.txt").exists() else []

# --------------------------------------------------
# KPIs
# --------------------------------------------------
st.subheader("📈 System KPIs")
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Errors", errors["Count"].sum())
c2.metric("Error Types", len(errors))
c3.metric("ML Anomalies", len(anomalies))
c4.metric("Security Events", len(attacks))

# --------------------------------------------------
# Alerts
# --------------------------------------------------
st.subheader("🚨 Alerts")
if not alerts:
    st.success("System healthy")
else:
    for a in alerts:
        st.error(a)

# --------------------------------------------------
# Root cause
# --------------------------------------------------
st.subheader("🔍 Root Cause Analysis")
if not root.empty:
    st.table(root)
else:
    st.info("No root cause detected")

# --------------------------------------------------
# Prediction
# --------------------------------------------------
st.subheader("🔮 Incident Prediction")
st.warning(pred) if pred else st.info("No prediction")

# --------------------------------------------------
# Tabs
# --------------------------------------------------
t1, t2, t3 = st.tabs(["Errors", "Anomalies", "Security"])

with t1:
    if not errors.empty:
        st.bar_chart(errors.set_index("Error Code"))

with t2:
    st.dataframe(anomalies.head(30))

with t3:
    st.dataframe(attacks.head(30))

# --------------------------------------------------
# Export
# --------------------------------------------------
if st.button("📤 Export Snapshot"):
    subprocess.run(["python", "analyzer.py"], shell=True)
    st.success("Snapshot exported to output/dashboard_snapshot.txt")

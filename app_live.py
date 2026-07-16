import streamlit as st
import time

from services.intelligence.llm_agent import explain_alert

LOG_FILE = "data/live_logs.txt"

st.set_page_config(page_title="SOC AI Dashboard", layout="wide")

st.title("🚨 Real-Time SOC AI Dashboard")

placeholder = st.empty()

def read_logs():
    try:
        with open(LOG_FILE, "r") as f:
            return f.readlines()[-10:]  # last 10 logs
    except:
        return []

while True:
    logs = read_logs()

    with placeholder.container():
        st.subheader("📥 Incoming Logs")

        for log in reversed(logs):
            log = log.strip()
            if not log:
                continue

            st.write(f"🔹 {log}")

            alert = {
                "type": "brute_force" if "login" in log.lower() else "anomaly",
                "description": log
            }

            with st.expander("🔍 Analyze"):
                response = explain_alert(alert)
                st.write(response)

    time.sleep(5)
import streamlit as st
import requests

st.title("🛡️ AI Cybersecurity SOC Dashboard")

st.write("Click below to analyze logs and detect threats")

if st.button("Analyze Logs"):
    response = requests.get("http://127.0.0.1:8000/analyze")

    if response.status_code == 200:
        data = response.json()

        for item in data["results"]:
            st.subheader("🚨 Alert Detected")
            st.json(item["alert"])

            st.subheader("🧠 AI Explanation")
            st.text(item["explanation"])
    else:
        st.error("Failed to fetch data from API")
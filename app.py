import streamlit as st
import requests

st.set_page_config(page_title="AI SOC Dashboard", layout="wide")

st.title("🚨 AI Cybersecurity SOC Agent")

st.write("Enter alert details to analyze threats using AI")

# INPUTS
alert_type = st.selectbox(
    "Alert Type",
    ["brute_force", "phishing", "malware", "port_scan", "data_exfiltration"]
)

source_ip = st.text_input("Source IP", "192.168.1.5")
target = st.text_input("Target", "vpn")
severity = st.selectbox("Severity", ["low", "medium", "high", "critical"])
count = st.number_input("Event Count", min_value=1, value=5)
description = st.text_area("Description", "Multiple failed login attempts")

# BUTTON
if st.button("🔍 Analyze Alert"):

    payload = {
        "type": alert_type,
        "source_ip": source_ip,
        "target": target,
        "severity": severity,
        "count": count,
        "description": description
    }

    response = requests.post(
        "http://127.0.0.1:8001/analyze",
        json=payload
    )

    if response.status_code == 200:
        data = response.json()

        st.success("Analysis Complete ✅")

        # METRICS
        col1, col2 = st.columns(2)

        with col1:
            st.subheader("🎯 MITRE ATT&CK")
            st.json(data["mitre"])

        with col2:
            st.subheader("📊 Confidence Score")
            st.metric(label="Confidence", value=f"{data['confidence']}%")

        # TEXT SECTIONS
        st.subheader("📌 Executive Summary")
        st.write(data["summary"])

        st.subheader("💼 Business Impact")
        st.write(data["impact"])

        st.subheader("🧠 AI Analysis")
        st.write(data["analysis"])

        st.subheader("📄 Full SOC Report")
        st.text(data["report"])

    else:
        st.error("API Error ❌")
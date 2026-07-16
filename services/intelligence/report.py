def generate_report(alert, mitre, confidence, summary, impact, analysis):
    return f"""
==============================
🚨 SOC INCIDENT REPORT
==============================

Alert Type: {alert.get("type")}
Severity: {alert.get("severity")}
Source IP: {alert.get("source_ip")}
Target: {alert.get("target", "N/A")}
Event Count: {alert.get("count", "N/A")}

------------------------------
MITRE ATT&CK
------------------------------
Tactic: {mitre['tactic']}
Technique: {mitre['technique']}
Technique ID: {mitre['technique_id']}

------------------------------
CONFIDENCE SCORE
------------------------------
{confidence}%

------------------------------
EXECUTIVE SUMMARY
------------------------------
{summary}

------------------------------
BUSINESS IMPACT
------------------------------
{impact}

------------------------------
DETAILED AI ANALYSIS
------------------------------
{analysis}

==============================
END OF REPORT
==============================
"""
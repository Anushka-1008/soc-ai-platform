MITRE_MAPPING = {
    "brute_force": {
        "tactic": "Credential Access",
        "technique": "Brute Force",
        "technique_id": "T1110",
    },
    "phishing": {
        "tactic": "Initial Access",
        "technique": "Phishing",
        "technique_id": "T1566",
    },
    "malware": {
        "tactic": "Execution",
        "technique": "User Execution",
        "technique_id": "T1204",
    },
    "port_scan": {
        "tactic": "Reconnaissance",
        "technique": "Active Scanning",
        "technique_id": "T1595",
    },
    "data_exfiltration": {
        "tactic": "Exfiltration",
        "technique": "Exfiltration Over Web",
        "technique_id": "T1041",
    },
    "privilege_escalation": {
        "tactic": "Privilege Escalation",
        "technique": "Exploitation",
        "technique_id": "T1068",
    },
    "anomaly": {
        "tactic": "Unknown",
        "technique": "Unknown",
        "technique_id": "N/A",
    },
}


def map_to_mitre(alert_type: str):
    alert_type = alert_type.lower()
    return MITRE_MAPPING.get(alert_type, MITRE_MAPPING["anomaly"])
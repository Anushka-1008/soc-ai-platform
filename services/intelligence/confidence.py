def calculate_confidence(alert: dict) -> int:
    score = 50  # base score

    # Increase based on event count
    count = alert.get("count", 1)
    if count > 100:
        score += 30
    elif count > 10:
        score += 20
    elif count > 3:
        score += 10

    # Increase based on severity
    severity = alert.get("severity", "").lower()
    if severity == "critical":
        score += 30
    elif severity == "high":
        score += 20
    elif severity == "medium":
        score += 10

    # Increase based on attack type
    alert_type = alert.get("type", "")
    if alert_type in ["malware", "data_exfiltration"]:
        score += 30
    elif alert_type in ["brute_force", "privilege_escalation"]:
        score += 20
    elif alert_type in ["phishing"]:
        score += 15

    # Cap at 100
    return min(score, 100)
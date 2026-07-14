from collections import defaultdict

def detect_brute_force(df, threshold=1):
    failed_logins = defaultdict(int)

    for _, row in df.iterrows():
        if row["event"] == "LOGIN_FAILED":
            failed_logins[row["ip"]] += 1

    alerts = []

    for ip, count in failed_logins.items():
        if count > threshold:
            alerts.append({
                "type": "brute_force",
                "source_ip": ip,
                "count": count,
                "severity": "high",
                "description": f"{count} failed login attempts detected"
            })

    return alerts
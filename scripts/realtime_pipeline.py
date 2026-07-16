import time

from services.intelligence.llm_agent import explain_alert

LOG_FILE = "data/live_logs.txt"

def read_new_logs(last_position):
    with open(LOG_FILE, "r") as f:
        f.seek(last_position)
        lines = f.readlines()
        new_position = f.tell()
    return lines, new_position


def convert_log_to_alert(log_line):
    log_line = log_line.lower()

    if "failed login" in log_line:
        return {
            "type": "brute_force",
            "source_ip": "unknown",
            "count": 1,
            "severity": "high",
            "description": log_line
        }

    elif "port scan" in log_line:
        return {"type": "port_scan", "description": log_line}

    elif "malware" in log_line:
        return {"type": "malware", "description": log_line}

    elif "exfiltration" in log_line:
        return {"type": "data_exfiltration", "description": log_line}

    return {"type": "anomaly", "description": log_line}


def run_realtime():
    print("🚀 Real-time SOC started...\n")

    last_position = 0

    while True:
        logs, last_position = read_new_logs(last_position)

        for log in logs:
            log = log.strip()
            if not log:
                continue

            print(f"\n📥 New Log: {log}")

            alert = convert_log_to_alert(log)

            print("⚠️ Alert Detected:", alert["type"])

            response = explain_alert(alert)

            print("\n🧠 AI RESPONSE:\n")
            print(response)
            print("\n" + "="*60)

        time.sleep(2)


if __name__ == "__main__":
    run_realtime()
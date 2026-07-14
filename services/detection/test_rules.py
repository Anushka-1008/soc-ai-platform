from services.ingestion.parser import parse_logs
from services.detection.rules import detect_brute_force
from services.intelligence.llm_agent import explain_alert

df = parse_logs("data/logs.txt")

alerts = detect_brute_force(df)

print("Detected Alerts:")

for alert in alerts:
    print("\nRAW ALERT:")
    print(alert)

    print("\nAI EXPLANATION:")
    print(explain_alert(alert))
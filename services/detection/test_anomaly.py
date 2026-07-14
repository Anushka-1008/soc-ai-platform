from services.ingestion.parser import parse_logs
from services.detection.anomaly import detect_anomalies

df = parse_logs("data/logs.txt")

anomalies = detect_anomalies(df)

print("Anomalies Detected:")
print(anomalies)
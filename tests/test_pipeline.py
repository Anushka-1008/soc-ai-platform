from services.ingestion.parser import parse_logs
from services.detection.rules import detect_brute_force
from services.intelligence.llm_agent import explain_alert
from services.intelligence.mitre_mapper import map_to_mitre
from services.intelligence.confidence import calculate_confidence
from services.intelligence.summarizer import generate_summary
from services.intelligence.impact import generate_impact
from services.intelligence.report import generate_report

df = parse_logs("data/logs.txt")
alerts = detect_brute_force(df)

for alert in alerts:
    mitre = map_to_mitre(alert["type"])
    confidence = calculate_confidence(alert)

    summary = generate_summary(alert)
    impact = generate_impact(alert)
    analysis = explain_alert(alert)

    report = generate_report(
        alert, mitre, confidence, summary, impact, analysis
    )

    print(report)
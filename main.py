from fastapi import FastAPI
from pydantic import BaseModel

from services.intelligence.llm_agent import explain_alert
from services.intelligence.mitre_mapper import map_to_mitre
from services.intelligence.confidence import calculate_confidence
from services.intelligence.summarizer import generate_summary
from services.intelligence.impact import generate_impact
from services.intelligence.report import generate_report

app = FastAPI(title="AI SOC Agent")

# 📦 Request Schema
class Alert(BaseModel):
    type: str
    source_ip: str | None = None
    target: str | None = None
    severity: str | None = "medium"
    count: int | None = 1
    description: str | None = None


@app.get("/")
def home():
    return {"message": "SOC AI API is running 🚀"}


@app.post("/analyze")
def analyze_alert(alert: Alert):
    alert_dict = alert.dict()

    mitre = map_to_mitre(alert_dict["type"])
    confidence = calculate_confidence(alert_dict)

    summary = generate_summary(alert_dict)
    impact = generate_impact(alert_dict)
    analysis = explain_alert(alert_dict)

    report = generate_report(
        alert_dict,
        mitre,
        confidence,
        summary,
        impact,
        analysis
    )

    return {
        "alert": alert_dict,
        "mitre": mitre,
        "confidence": confidence,
        "summary": summary,
        "impact": impact,
        "analysis": analysis,
        "report": report
    }
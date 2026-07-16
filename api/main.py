from fastapi import FastAPI
from services.ingestion.parser import parse_logs
from services.detection.rules import detect_brute_force
from services.intelligence.llm_agent import explain_alert

app = FastAPI()


@app.get("/")
def home():
    return {"message": "SOC AI Agent is running 🚀"}


@app.get("/analyze")
def analyze_logs():
    # Step 1: Parse logs
    df = parse_logs("data/logs.txt")

    # Step 2: Detect threats
    alerts = detect_brute_force(df)

    # Step 3: Add AI explanations
    results = []
    for alert in alerts:
        explanation = explain_alert(alert)
        results.append({
            "alert": alert,
            "explanation": explanation
        })

    return {"results": results}


@app.get("/health")
def health():
    return {"status": "ok"}
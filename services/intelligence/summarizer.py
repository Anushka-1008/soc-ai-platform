import requests
from config.settings import OLLAMA_URL, MODEL_NAME

def generate_summary(alert: dict) -> str:
    prompt = f"""
You are a SOC analyst writing a short executive summary.

Summarize this alert in 3-4 lines for a non-technical manager.

Alert:
{alert}

Keep it simple, clear, and professional.
"""

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL_NAME,
            "prompt": prompt,
            "stream": False
        }
    )

    return response.json()["response"]
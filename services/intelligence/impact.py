import requests
from config.settings import OLLAMA_URL, MODEL_NAME

def generate_impact(alert: dict) -> str:
    prompt = f"""
You are a cybersecurity expert.

Explain the BUSINESS IMPACT of this alert.

Focus on:
- Data risk
- Financial risk
- System impact
- Reputation damage

Keep it short (3-4 lines), clear, and non-technical.

Alert:
{alert}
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
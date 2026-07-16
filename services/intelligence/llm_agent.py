"""Rule-based threat explanation for SOC alerts (no external API)."""

from typing import Any
from config.settings import OLLAMA_URL, MODEL_NAME

# Known alert types -> attack context and default remediation steps
THREAT_KNOWLEDGE: dict[str, dict[str, Any]] = {
    "brute_force": {
        "attack": (
            "An attacker is attempting to guess login credentials by trying "
            "many username/password combinations against an authentication service."
        ),
        "default_severity": "high",
        "actions": [
            "Block the source IP at the firewall or WAF.",
            "Review authentication logs for any successful logins from this IP.",
            "Enable or tighten account lockout and MFA policies.",
            "Notify affected users if any accounts may be compromised.",
        ],
    },
    "port_scan": {
        "attack": (
            "A host is probing multiple ports on a target system, which is often "
            "reconnaissance before an exploit attempt."
        ),
        "default_severity": "medium",
        "actions": [
            "Block or rate-limit the scanning IP.",
            "Verify no unexpected services are exposed on the scanned ports.",
            "Check for follow-up exploit attempts from the same source.",
        ],
    },
    "malware": {
        "attack": (
            "Malicious software was detected on a system. It may steal data, "
            "spread to other hosts, or provide remote access to an attacker."
        ),
        "default_severity": "critical",
        "actions": [
            "Isolate the affected host from the network immediately.",
            "Collect forensic artifacts (process list, file hashes, network connections).",
            "Scan adjacent systems for similar indicators of compromise.",
            "Reimage the host or remove the malware per your incident playbook.",
        ],
    },
    "phishing": {
        "attack": (
            "A suspicious email or link was identified. Phishing attempts trick "
            "users into revealing credentials or downloading malware."
        ),
        "default_severity": "high",
        "actions": [
            "Quarantine the email and block the sender domain or URL.",
            "Search mail logs for other recipients of the same message.",
            "Reset credentials for any user who clicked the link or entered data.",
            "Send a security awareness reminder to affected staff.",
        ],
    },
    "data_exfiltration": {
        "attack": (
            "Unusually large or suspicious outbound data transfer was detected. "
            "This may indicate stolen data being sent to an external server."
        ),
        "default_severity": "critical",
        "actions": [
            "Block outbound traffic to the destination IP or domain.",
            "Identify the process and user account responsible for the transfer.",
            "Preserve logs and packet captures for investigation.",
            "Assess what data may have been exposed and trigger breach procedures if needed.",
        ],
    },
    "privilege_escalation": {
        "attack": (
            "A user or process attempted to gain higher privileges than authorized, "
            "which could allow full control of a system."
        ),
        "default_severity": "high",
        "actions": [
            "Disable or suspend the involved account pending review.",
            "Audit recent permission changes and sudo/admin activity.",
            "Patch vulnerable services that may have been exploited.",
            "Review least-privilege policies for the affected system.",
        ],
    },
    "anomaly": {
        "attack": (
            "Behavior deviated significantly from the established baseline. "
            "This may indicate a compromised account or unauthorized activity."
        ),
        "default_severity": "medium",
        "actions": [
            "Verify the activity with the user or system owner.",
            "Review recent login locations, times, and accessed resources.",
            "Increase monitoring on the affected account or asset.",
            "Escalate to the incident response team if the activity cannot be explained.",
        ],
    },
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

SEVERITY_GUIDANCE = {
    "critical": "Immediate response required — treat as an active incident.",
    "high": "Respond within the hour — significant risk to the organization.",
    "medium": "Investigate during business hours — monitor for escalation.",
    "low": "Log and review — likely low impact but worth tracking.",
    "info": "Informational only — no immediate action needed.",
}


def _normalize_severity(severity: str | None, default: str) -> str:
    if not severity:
        return default
    normalized = severity.strip().lower()
    return normalized if normalized in SEVERITY_ORDER else default


def _format_actions(actions: list[str]) -> str:
    return "\n".join(f"  {i}. {action}" for i, action in enumerate(actions, start=1))

import requests

def explain_alert(alert):
    prompt = f"""
You are a cybersecurity SOC analyst.

Analyze this alert and explain it clearly:

Alert:
{alert}

Provide:
- What the attack is
- Why it is dangerous
- Severity
- Recommended actions
"""

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL_NAME,
            "prompt": prompt,
            "stream": False
        }
    )

    result = response.json()
    return result["response"]

if __name__ == "__main__":
    sample_alert = {
        "type": "brute_force",
        "severity": "high",
        "source_ip": "203.0.113.45",
        "target": "vpn-gateway",
        "count": 847,
        "description": "847 failed SSH login attempts in 12 minutes",
    }
    print(explain_alert(sample_alert))

from typing import Dict, Any

class Alert:
    def __init__(self, data: Dict[str, Any]):
        self.type = data.get("type")
        self.source_ip = data.get("source_ip")
        self.count = data.get("count")
        self.severity = data.get("severity")
        self.description = data.get("description")

    def to_dict(self):
        return {
            "type": self.type,
            "source_ip": self.source_ip,
            "count": self.count,
            "severity": self.severity,
            "description": self.description
        }
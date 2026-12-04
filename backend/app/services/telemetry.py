from typing import List

def evaluate_incident_severity(event_type: str, detail: str) -> str:
    rules = {
        "heartbeat": "LOW",
        "focus_returned": "LOW",
        "exam_submit": "INFO",
        "focus_loss": "MEDIUM",
        "suspicious_keystroke": "HIGH",
        "clipboard_attempt": "HIGH",
        "shortcut_attempt": "HIGH"
    }
    return rules.get(event_type, "LOW")

def evaluate_insider_risk(student_uuid: str, events: List[dict]) -> int:
    risk_score = 0
    for evt in events:
        evt_type = evt.get("type", "") or evt.get("event_type", "")
        if "clipboard" in evt_type:
            risk_score += 25
        elif "shortcut" in evt_type:
            risk_score += 15
        elif "focus_loss" in evt_type:
            risk_score += 10
        elif "devtools" in evt_type:
            risk_score += 30
    
    return min(risk_score, 100)

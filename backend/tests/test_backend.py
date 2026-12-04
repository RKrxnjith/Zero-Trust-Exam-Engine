import pytest
import os
import sys
import hashlib
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.main import app
from app.services import staff
from app.exam import fairness
from app.forensic import watermark, tracer
from app.services.telemetry import evaluate_incident_severity

# Unit tests for staff logic
def test_staff_role_permissions():
    assert staff.get_role_permissions("MAIN_ADMIN") == ["*"]
    assert "questions:create" in staff.get_role_permissions("QUESTION_CREATOR")
    assert "questions:review" in staff.get_role_permissions("QUESTION_REVIEWER")
    assert "exam:unlock_final_5m" in staff.get_role_permissions("EXAM_CONTROLLER")
    assert "forensics:trace" in staff.get_role_permissions("SECURITY_ADMIN")

def test_risk_level_calculation():
    assert staff.calculate_risk_level(15) == "LOW"
    assert staff.calculate_risk_level(45) == "MEDIUM"
    assert staff.calculate_risk_level(75) == "HIGH"
    assert staff.calculate_risk_level(95) == "CRITICAL"

def test_staff_view_permissions():
    assert staff.can_view_question("REVIEWER", 2, 99, assigned_question_ids=[1, 2]) is False
    assert staff.can_view_question("REVIEWER", 2, 1, assigned_question_ids=[1, 2]) is True
    assert staff.can_view_question("QUESTION_CREATOR", 1, 99) is False
    assert staff.can_view_question("SECURITY_ADMIN", 4, 1) is False

@pytest.fixture
def test_client():
    with TestClient(app) as client:
        yield client

def test_health_endpoint(test_client):
    response = test_client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_student_authentication(test_client):
    response = test_client.post("/api/v1/student/authenticate", json={"identifier": "UUID-1788088589-NV2026-001"})
    assert response.status_code == 200
    assert response.json()["ok"] is True

def test_fetch_paper_no_answer_keys(test_client):
    response = test_client.get("/api/v1/student/fetch-paper?student_uuid=UUID-1788088589-NV2026-001")
    assert response.status_code == 200
    paper = response.json().get("questions") or response.json().get("paper")
    assert len(paper) > 0
    for q in paper:
        assert "correct_answer" not in q
        assert "correct_answer_encrypted" not in q

def test_generated_papers_fairness():
    q1 = {"id": 1, "irt_difficulty": 0.5, "marks": 1, "estimated_time_seconds": 60}
    q2 = {"id": 2, "irt_difficulty": 0.6, "marks": 1, "estimated_time_seconds": 60}
    form_a = [q1, q2]
    form_b = [q2, q1]
    report = fairness.FormEquivalenceValidator.validate_equivalence(form_a, form_b)
    assert report["is_fair"] is True

def test_zwsp_encode_decode():
    uuid_val = "UUID-1788088589-NV2026-001"
    md5_val = hashlib.md5(uuid_val.encode()).hexdigest()
    encoded = watermark.encode_uuid_zwsp(uuid_val)
    decoded = watermark.decode_uuid_zwsp(f"Hello{encoded}World")
    assert decoded == md5_val

def test_synonym_deterministic():
    text = "Please determine the velocity."
    uid = "UUID-1788088589-NV2026-001"
    res1 = watermark.apply_synonym_swap(text, uid, "1")
    res2 = watermark.apply_synonym_swap(text, uid, "1")
    assert res1 == res2

def test_ambiguous_leak_trace():
    res = tracer.trace_leak("A generic leak with no watermark.")
    assert res["likely_source_session"] is None
    assert "investigation lead" in res["forensic_investigation_lead"].lower()

def test_heartbeat_telemetry(test_client):
    payload = {
        "student_uuid": "UUID-1788088589-NV2026-001",
        "session_id": "UUID-1788088589-NV2026-001",
        "active_question_id": 1,
        "responses": {},
        "remaining_seconds": 3600
    }
    response = test_client.post("/api/v1/student/heartbeat", json=payload)
    assert response.status_code == 200

def test_security_event_severity(test_client):
    assert evaluate_incident_severity("clipboard_attempt", "ctrl+c") == "HIGH"
    assert evaluate_incident_severity("heartbeat", "ping") == "LOW"

def test_submission_receipt(test_client):
    test_client.get("/api/v1/student/fetch-paper?student_uuid=UUID-1788088589-NV2026-001")
    payload = {"student_uuid": "UUID-1788088589-NV2026-001", "answers": {"1": "11"}}
    response = test_client.post("/api/v1/student/submit", json=payload)
    assert response.status_code == 200
    assert "receipt_hash" in response.json()

def test_unauthorized_admin_rejected(test_client):
    response = test_client.get("/api/v1/admin/dashboard")
    assert response.status_code == 422
    response = test_client.get("/api/v1/admin/dashboard", headers={"x-admin-token": "invalid-token"})
    assert response.status_code in [401, 403]

def test_no_sensitive_secrets_in_responses(test_client):
    response = test_client.get("/api/v1/student/fetch-paper?student_uuid=UUID-1788088589-NV2026-001")
    paper_str = str(response.json())
    assert "admin_token" not in paper_str.lower()
    assert "master_key" not in paper_str.lower()

def test_no_duplicate_questions(test_client):
    response = test_client.get("/api/v1/student/fetch-paper?student_uuid=UUID-1788088589-NV2026-001")
    data = response.json()
    questions = data.get("questions") or data.get("paper", [])
    if isinstance(questions, list):
        question_ids = [q.get("id") for q in questions]
        assert len(question_ids) == len(set(question_ids))

def test_openapi_schema_loads(test_client):
    response = test_client.get("/openapi.json")
    assert response.status_code == 200
    assert "paths" in response.json()

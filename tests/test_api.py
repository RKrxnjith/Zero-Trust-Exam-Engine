import pytest
import os
import sys
import time
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../backend')))

from app.main import app
from app.core.config import settings

@pytest.fixture(autouse=True)
def init_test_db():
    with TestClient(app) as test_client:
        yield test_client

client = TestClient(app)

def test_admin_dashboard_auth():
    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/admin/dashboard")
        assert response.status_code == 422 # Missing required header
        
        response = test_client.get("/api/v1/admin/dashboard", headers={"x-admin-token": "invalid"})
        assert response.status_code in [401, 403]

def test_health_endpoint():
    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/health")
        assert response.status_code == 200
        assert response.json()["status"] in ["ok", "healthy"]

def test_openapi_schema_loads():
    with TestClient(app) as test_client:
        response = test_client.get("/openapi.json")
        assert response.status_code == 200
        schema = response.json()
        assert "paths" in schema

# --- 1. Student Creation & UUID Generation ---
def test_student_creation_and_permanent_uuid():
    with TestClient(app) as test_client:
        admin_headers = {"x-admin-token": settings.ADMIN_TOKEN}
        roll = f"TEST-ROLL-{int(time.time() * 1000)}"
        resp = test_client.post("/api/v1/admin/students", headers=admin_headers, json={
            "name": "Integration Test Candidate",
            "roll_no": roll,
            "seat_number": "B-205",
            "assigned_exam_id": "EXAM-2026-001"
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["ok"] is True
        assert data["uuid"].startswith("UUID-")
        assert data["roll_no"] == roll

# --- 2. Student Authentication & Validation ---
def test_student_authentication_flow():
    with TestClient(app) as test_client:
        admin_headers = {"x-admin-token": settings.ADMIN_TOKEN}
        roll = f"AUTH-ROLL-{int(time.time() * 1000)}"
        create_resp = test_client.post("/api/v1/admin/students", headers=admin_headers, json={
            "name": "Auth Test Candidate",
            "roll_no": roll,
            "seat_number": "C-301",
            "assigned_exam_id": "EXAM-2026-001"
        })
        student_uuid = create_resp.json()["uuid"]

        # Authenticate using registered permanent UUID
        auth_resp = test_client.post("/api/v1/student/authenticate", json={"identifier": student_uuid})
        assert auth_resp.status_code == 200
        auth_data = auth_resp.json()
        assert auth_data["ok"] is True
        assert auth_data["student_uuid"] == student_uuid
        assert auth_data["name"] == "Auth Test Candidate"
        assert auth_data["seat"] == "C-301"

def test_invalid_uuid_rejected():
    with TestClient(app) as test_client:
        auth_resp = test_client.post("/api/v1/student/authenticate", json={"identifier": "NON-EXISTENT-UUID-999"})
        assert auth_resp.status_code == 401

def test_disabled_student_rejected():
    with TestClient(app) as test_client:
        admin_headers = {"x-admin-token": settings.ADMIN_TOKEN}
        roll = f"DIS-ROLL-{int(time.time() * 1000)}"
        create_resp = test_client.post("/api/v1/admin/students", headers=admin_headers, json={
            "name": "Disabled Candidate",
            "roll_no": roll
        })
        student_uuid = create_resp.json()["uuid"]

        # Disable student
        test_client.put(f"/api/v1/admin/students/{student_uuid}", headers=admin_headers, json={"status": "DISABLED"})

        auth_resp = test_client.post("/api/v1/student/authenticate", json={"identifier": student_uuid})
        assert auth_resp.status_code == 403

# --- 3. Dynamic Paper Generation, Marks & No Secret Leakage ---
def test_student_fetch_paper_no_secrets():
    with TestClient(app) as test_client:
        auth_resp = test_client.post("/api/v1/student/authenticate", json={"identifier": "UUID-1788088589-NV2026-001"})
        assert auth_resp.status_code == 200
        student_uuid = auth_resp.json()["student_uuid"]

        fetch_resp = test_client.get(f"/api/v1/student/fetch-paper?student_uuid={student_uuid}")
        assert fetch_resp.status_code == 200
        data = fetch_resp.json()
        assert data["ok"] is True
        questions = data["questions"]
        assert len(questions) > 0

        for q in questions:
            assert "correct_answer" not in q
            assert "answer_key" not in q
            assert "correct_answer_encrypted" not in q
            assert "marks" in q
            assert "type" in q or "question_type" in q

# --- 4. Final 5-Minute Unlock Workflow ---
def test_final_5m_unlock_by_exam_controller():
    with TestClient(app) as test_client:
        controller_headers = {"x-admin-token": settings.ADMIN_TOKEN, "x-staff-role": "EXAM_CONTROLLER"}
        creator_headers = {"x-admin-token": settings.ADMIN_TOKEN, "x-staff-role": "QUESTION_CREATOR"}

        # Question creator cannot trigger 5-minute unlock
        resp_unauth = test_client.post("/api/v1/admin/exams/EXAM-2026-001/unlock-final-5m", headers=creator_headers)
        assert resp_unauth.status_code == 403

        # Exam Controller can trigger 5-minute unlock
        resp_auth = test_client.post("/api/v1/admin/exams/EXAM-2026-001/unlock-final-5m", headers=controller_headers)
        assert resp_auth.status_code == 200
        assert resp_auth.json()["status"] == "FINAL_QUESTIONS_UNLOCKED"

# --- 5. Full RBAC Permissions Across Roles ---
def test_rbac_permissions_all_roles():
    with TestClient(app) as test_client:
        admin_headers = {"x-admin-token": settings.ADMIN_TOKEN, "x-staff-role": "MAIN_ADMIN"}
        creator_headers = {"x-admin-token": settings.ADMIN_TOKEN, "x-staff-role": "QUESTION_CREATOR"}
        reviewer_headers = {"x-admin-token": settings.ADMIN_TOKEN, "x-staff-role": "QUESTION_REVIEWER"}
        controller_headers = {"x-admin-token": settings.ADMIN_TOKEN, "x-staff-role": "EXAM_CONTROLLER"}
        security_headers = {"x-admin-token": settings.ADMIN_TOKEN, "x-staff-role": "SECURITY_ADMIN"}

        # 1. MAIN_ADMIN has full access
        assert test_client.get("/api/v1/admin/dashboard", headers=admin_headers).status_code == 200
        assert test_client.get("/api/v1/admin/students", headers=admin_headers).status_code == 200
        assert test_client.get("/api/v1/admin/live-sessions", headers=admin_headers).status_code == 200
        assert test_client.get("/api/v1/admin/submissions", headers=admin_headers).status_code == 200
        assert test_client.get("/api/v1/admin/audit-logs", headers=admin_headers).status_code == 200
        assert test_client.get("/api/v1/admin/staff", headers=admin_headers).status_code == 200

        # 2. QUESTION_CREATOR can create question, cannot view live sessions
        assert test_client.get("/api/v1/admin/live-sessions", headers=creator_headers).status_code == 403
        q_resp = test_client.post("/api/v1/admin/questions", headers=creator_headers, json={
            "subject": "Chemistry",
            "topic": "Organic",
            "question_type": "MCQ",
            "marks": 3,
            "question_text": "What is the molecular formula of benzene?",
            "options": ["C6H6", "C6H12", "CH4", "C2H2"],
            "correct_answer": "C6H6"
        })
        # Re-running the suite uses the same development vault. The duplicate
        # guard is expected to reject this exact prompt after its first run.
        assert q_resp.status_code in {200, 409}
        if q_resp.status_code == 200:
            # 3. QUESTION_REVIEWER can review questions
            rev_resp = test_client.post(f"/api/v1/admin/questions/{q_resp.json()['id']}/review", headers=reviewer_headers, json={
                "status": "approved"
            })
            assert rev_resp.status_code == 200
        else:
            assert "identical question" in q_resp.json()["detail"].lower()

        # 4. EXAM_CONTROLLER can view students and live sessions, cannot create question
        assert test_client.get("/api/v1/admin/students", headers=controller_headers).status_code == 200
        assert test_client.get("/api/v1/admin/live-sessions", headers=controller_headers).status_code == 200
        assert test_client.post("/api/v1/admin/questions", headers=controller_headers, json={"subject": "X", "topic": "Y", "question_text": "Q", "correct_answer": "A"}).status_code == 403

        # 5. SECURITY_ADMIN can view audit logs and run forensic trace, answer keys stripped
        assert test_client.get("/api/v1/admin/audit-logs", headers=security_headers).status_code == 200
        q_sec = test_client.get("/api/v1/admin/questions", headers=security_headers).json()
        for q in q_sec.get("questions", []):
            assert "correct_answer" not in q

# --- 6. Student Exam Submission & Cryptographic Receipt ---
def test_student_submission_flow():
    with TestClient(app) as test_client:
        auth_resp = test_client.post("/api/v1/student/authenticate", json={"identifier": "UUID-1788088589-NV2026-001"})
        student_uuid = auth_resp.json()["student_uuid"]

        # Fetch paper
        fetch_resp = test_client.get(f"/api/v1/student/fetch-paper?student_uuid={student_uuid}")
        assert fetch_resp.status_code == 200

        # Submit exam
        submit_resp = test_client.post("/api/v1/student/submit", json={
            "student_uuid": student_uuid,
            "answers": {"1": "W = nRT ln(V2/V1)"},
            "remaining_seconds": 3000,
            "auto_submit": False
        })
        assert submit_resp.status_code == 200
        data = submit_resp.json()
        assert data["ok"] is True
        assert "receipt_hash" in data
        assert "score" in data
        assert "total_marks" in data
        assert "percentage" in data

# --- 7. Forensic Leak Tracer Attribution ---
def test_forensic_leak_trace_attribution():
    with TestClient(app) as test_client:
        admin_headers = {"x-admin-token": settings.ADMIN_TOKEN}

        # Generate a watermarked paper for student
        test_client.get("/api/v1/student/fetch-paper?student_uuid=UUID-1788088589-NV2026-001")
        
        # Test tracing with leaked text
        trace_resp = test_client.post("/api/v1/admin/forensic/trace", headers=admin_headers, json={
            "leaked_text": "determine the work done in an isothermal expansion of an ideal gas."
        })
        assert trace_resp.status_code == 200
        data = trace_resp.json()
        assert "verdict" in data
        assert "confidence" in data
        assert "forensic_investigation_lead" in data

import os
import sys
import time

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../backend")))

from app.main import app
from app.core.config import settings
from app.services.behavioral import model
from app.security import rsa as rsa_security


def test_real_staff_login_and_role_is_server_derived():
    with TestClient(app) as client:
        login = client.post("/api/v1/admin/auth/login", json={
            "email": "admin@nivasha.org", "password": os.environ.get("DEV_STAFF_PASSWORD", "Nivasha-Dev-2026!")
        })
        assert login.status_code == 200
        token = login.json()["token"]
        profile = client.get("/api/v1/admin/me", headers={
            "X-Admin-Token": f"Bearer {token}", "X-Staff-Role": "QUESTION_CREATOR"
        })
        assert profile.status_code == 200
        assert profile.json()["role"] == "MAIN_ADMIN"


def test_created_staff_receives_permanent_id_and_can_login_with_it():
    with TestClient(app) as client:
        admin = client.post("/api/v1/admin/auth/login", json={
            "email": "admin@nivasha.org", "password": os.environ.get("DEV_STAFF_PASSWORD", "Nivasha-Dev-2026!")
        })
        token = admin.json()["token"]
        password = "New-Staff-2026!"
        created = client.post("/api/v1/admin/staff", headers={"X-Admin-Token": f"Bearer {token}"}, json={
            "name": "Staff ID Test User", "email": f"staff-{time.time_ns()}@nivasha.test",
            "phone": "+91 90000 01234", "role": "QUESTION_CREATOR", "password": password
        })
        assert created.status_code == 200
        staff_id = created.json()["staff_id"]
        assert staff_id.startswith("STAFF-")
        login = client.post("/api/v1/admin/auth/login", json={"staff_id": staff_id, "password": password})
        assert login.status_code == 200
        assert login.json()["staff"]["staff_id"] == staff_id


def test_staff_initial_password_pattern_and_self_service_settings():
    with TestClient(app) as client:
        admin = client.post("/api/v1/admin/auth/login", json={
            "email": "admin@nivasha.org", "password": os.environ.get("DEV_STAFF_PASSWORD", "Nivasha-Dev-2026!")
        }).json()
        created = client.post("/api/v1/admin/staff", headers={"X-Admin-Token": f"Bearer {admin['token']}"}, json={
            "name": "Ravi Kumar", "email": f"ravi-{time.time_ns()}@nivasha.test",
            "phone": "+91 98765 46789", "role": "QUESTION_REVIEWER"
        })
        assert created.status_code == 200
        assert created.json()["initial_password"] == "RAVI6789!Z"
        login = client.post("/api/v1/admin/auth/login", json={
            "staff_id": created.json()["staff_id"], "password": "RAVI6789!Z"
        }).json()
        updated = client.put("/api/v1/admin/me", headers={"X-Admin-Token": f"Bearer {login['token']}"}, json={
            "name": "Ravi K.", "email": "ravi.updated@nivasha.test", "phone": "+91 99999 11111"
        })
        assert updated.status_code == 200
        assert updated.json()["staff"]["phone"].endswith("11111")


def test_invalid_staff_session_is_rejected():
    with TestClient(app) as client:
        assert client.get("/api/v1/admin/me", headers={"X-Admin-Token": "Bearer invalid"}).status_code == 401


def test_admin_cannot_choose_student_uuid():
    with TestClient(app) as client:
        roll = f"SERVER-UUID-{time.time_ns()}"
        response = client.post("/api/v1/admin/students", headers={"X-Admin-Token": settings.ADMIN_TOKEN}, json={
            "name": "Server UUID Candidate", "roll_no": roll, "uuid": "UUID-CALLER-CONTROLLED"
        })
        assert response.status_code == 200
        assert response.json()["uuid"] != "UUID-CALLER-CONTROLLED"
        assert response.json()["uuid"].startswith("UUID-")


def test_rsa_4096_signatures_are_verifiable():
    payload = b"zero-trust-receipt"
    signature = rsa_security.sign(payload)
    assert rsa_security.verify(payload, signature)
    assert not rsa_security.verify(payload + b"tampered", signature)
    assert "BEGIN PUBLIC KEY" in rsa_security.public_key_pem()


def test_behavioral_autoencoder_scores_anomalous_activity_higher():
    normal = model.anomaly_score({"focus_loss": 1})
    anomalous = model.anomaly_score({
        "clipboard_attempt": 5, "shortcut_attempt": 5, "devtools_attempt": 5,
        "screen_capture_attempt": 5, "print_attempt": 5,
    })
    assert anomalous > normal


def test_security_policy_requires_security_permission():
    with TestClient(app) as client:
        denied = client.get("/api/v1/admin/security-policy", headers={
            "X-Admin-Token": settings.ADMIN_TOKEN, "X-Staff-Role": "QUESTION_CREATOR"
        })
        allowed = client.get("/api/v1/admin/security-policy", headers={
            "X-Admin-Token": settings.ADMIN_TOKEN, "X-Staff-Role": "SECURITY_ADMIN"
        })
        assert denied.status_code == 403
        assert allowed.status_code == 200
        assert any(row["event_type"] == "clipboard_attempt" for row in allowed.json()["events"])


def test_main_admin_can_authorize_final_five_minute_release():
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/admin/exams/EXAM-2026-001/unlock-final-5m",
            headers={"X-Admin-Token": settings.ADMIN_TOKEN},
        )
        assert response.status_code == 200
        assert response.json()["status"] == "FINAL_QUESTIONS_UNLOCKED"


def test_persistent_credentials_are_masked_after_creation():
    with TestClient(app) as client:
        headers = {"X-Admin-Token": settings.ADMIN_TOKEN}
        roll = f"MASK-{time.time_ns()}"
        created = client.post("/api/v1/admin/students", headers=headers, json={
            "name": "Masked Candidate", "roll_no": roll
        })
        assert created.status_code == 200
        full_uuid = created.json()["uuid"]
        roster = client.get("/api/v1/admin/students", headers=headers).json()
        row = next(item for item in roster if item["roll_no"] == roll)
        assert row["uuid"].startswith("UUID-********-")
        assert row["uuid"].endswith(full_uuid[-4:])
        assert row["uuid"] != full_uuid
        staff = client.get("/api/v1/admin/staff", headers=headers).json()
        assert all(not item.get("staff_id") or "********" in item["staff_id"] for item in staff)


def test_forensic_analysis_creates_tamper_evident_evidence_record():
    with TestClient(app) as client:
        response = client.post("/api/v1/admin/forensic/trace", headers={
            "X-Admin-Token": settings.ADMIN_TOKEN
        }, json={"leaked_text": "A controlled forensic evidence sample."})
        assert response.status_code == 200
        data = response.json()
        assert data["evidence_id"].startswith("EVD-")
        assert len(data["integrity_hash"]) == 64


def test_question_creator_cannot_self_approve_via_update():
    with TestClient(app) as client:
        creator = {"X-Admin-Token": "token-role-question_creator"}
        created = client.post("/api/v1/admin/questions", headers=creator, json={
            "subject": "Security", "topic": "RBAC", "question_type": "TRUE_FALSE",
            "question_text": "Least privilege limits access.", "correct_answer": True
        })
        assert created.status_code == 200
        bypass = client.put(f"/api/v1/admin/questions/{created.json()['id']}", headers=creator,
                            json={"status": "APPROVED"})
        assert bypass.status_code == 409


def test_admin_can_read_submitted_attempt_without_changing_it():
    with TestClient(app) as client:
        admin_headers = {"X-Admin-Token": settings.ADMIN_TOKEN}
        roll = f"ATTEMPT-{time.time_ns()}"
        student = client.post("/api/v1/admin/students", headers=admin_headers, json={
            "name": "Attempt Review Candidate", "roll_no": roll
        }).json()
        auth = client.post("/api/v1/student/authenticate", json={"identifier": student["uuid"]}).json()
        student_headers = {"Authorization": f"Bearer {auth['token']}"}
        paper = client.get("/api/v1/student/exam", headers=student_headers).json()["questions"]
        answers = {str(paper[0]["id"]): "intentionally incorrect"}
        client.post("/api/v1/student/heartbeat", headers=student_headers, json={
            "student_uuid": student["uuid"], "session_id": auth["session_id"], "responses": answers,
            "flags": {str(paper[0]["id"]): True}, "current_question": 0
        })
        submitted = client.post("/api/v1/student/submit", headers=student_headers, json={
            "student_uuid": student["uuid"], "exam_id": auth["exam_id"], "answers": answers
        })
        assert submitted.status_code == 200
        receipt_hash = submitted.json()["receipt_hash"]
        review = client.get(f"/api/v1/admin/submissions/{receipt_hash}/attempt-review", headers=admin_headers)
        assert review.status_code == 200
        data = review.json()
        assert data["student"]["uuid"] == student["uuid"]
        reviewed_question = next(item for item in data["questions"] if item["id"] == paper[0]["id"])
        assert reviewed_question["submitted_answer"] == "intentionally incorrect"
        assert reviewed_question["marked_for_review"] is True
        again = client.get(f"/api/v1/admin/submissions/{receipt_hash}/attempt-review", headers=admin_headers)
        assert again.json()["questions"] == data["questions"]
        denied = client.get(f"/api/v1/admin/submissions/{receipt_hash}/attempt-review", headers={"X-Admin-Token": "token-role-question_creator"})
        assert denied.status_code == 403
    # A new application lifespan simulates a backend restart; the SQLite-backed
    # completed attempt must still be available without creating another record.
    with TestClient(app) as restarted_client:
        persisted = restarted_client.get(
            f"/api/v1/admin/submissions/{receipt_hash}/attempt-review", headers=admin_headers
        )
        assert persisted.status_code == 200
        assert persisted.json()["questions"] == data["questions"]

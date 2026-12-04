# -*- coding: utf-8 -*-
"""
Zero Trust Exam Engine — End-to-End API Validation Script
Run from the project root: python scripts/validate_system.py
"""
import sys, io
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

import json
import time
import urllib.request
import urllib.error
import os

BASE = "http://127.0.0.1:8080"
ADMIN_EMAIL = os.environ.get("VALIDATION_ADMIN_EMAIL", "admin@nivasha.org")
# Keep this aligned with backend.app.db.database._DEV_ADMIN_PASSWORD.  Operators
# can override it without putting credentials in this repository.
ADMIN_PASSWORD = os.environ.get("VALIDATION_ADMIN_PASSWORD", os.environ.get("ADMIN_PASSWORD", "Nivasha-Dev-2026!"))

passed = 0
failed = 0
warnings = 0

def section(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")

def check(label, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {label}" + (f" | {detail}" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {label}" + (f" | {detail}" if detail else ""))

def warn(label, detail=""):
    global warnings
    warnings += 1
    print(f"  [WARN] {label}" + (f" | {detail}" if detail else ""))

def api(method, path, body=None, headers=None):
    url = BASE + path
    data = json.dumps(body).encode('utf-8') if body else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header('Content-Type', 'application/json')
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except Exception:
            return e.code, {}
    except Exception as ex:
        return 0, {"error": str(ex)}


# ─────────────────────────────────────────────────────
section("1. BACKEND HEALTH")
# ─────────────────────────────────────────────────────
status, data = api("GET", "/api/v1/health")
check("Health endpoint responds 200", status == 200, str(data))


# ─────────────────────────────────────────────────────
section(f"2. ADMIN LOGIN ({ADMIN_EMAIL})")
# ─────────────────────────────────────────────────────
status, data = api("POST", "/api/v1/admin/auth/login", {
    "email": ADMIN_EMAIL,
    "password": ADMIN_PASSWORD
})
check("Admin login returns 200", status == 200, str(data.get("staff", {}).get("role")))
check("Admin role is MAIN_ADMIN", data.get("staff", {}).get("role") == "MAIN_ADMIN")
check("Admin token returned", bool(data.get("token")))
ADMIN_TOKEN = data.get("token", "")
ADMIN_HEADERS = {"X-Admin-Token": f"Bearer {ADMIN_TOKEN}"}


# ─────────────────────────────────────────────────────
section("3. STAFF MANAGEMENT")
# ─────────────────────────────────────────────────────
status, data = api("GET", "/api/v1/admin/staff", headers=ADMIN_HEADERS)
check("List staff returns 200", status == 200)
check("Staff list is non-empty", isinstance(data, list) and len(data) > 0, f"{len(data) if isinstance(data, list) else 0} staff")

# Find a non-admin staff to test login
staff_list = data if isinstance(data, list) else []
test_staff = next((s for s in staff_list if s.get("role") != "MAIN_ADMIN" and s.get("status") == "active"), None)

if test_staff:
    # Fetch the real (unmasked) staff_id from creation — we'll create a new one instead
    status2, new_staff = api("POST", "/api/v1/admin/staff", {
        "name": "Test Validation Staff",
        "role": "QUESTION_CREATOR",
        "phone": "9999999999"
    }, headers=ADMIN_HEADERS)
    check("Create new staff returns 200", status2 == 200, new_staff.get("staff_id", "")[:20])
    NEW_STAFF_ID = new_staff.get("staff_id", "")
    NEW_STAFF_DB_ID = new_staff.get("id", 0)
    check("New staff ID is permanent format", NEW_STAFF_ID.startswith("STAFF-"))

    if NEW_STAFF_ID:
        # Test staff login with Staff ID
        status3, staff_login = api("POST", "/api/v1/admin/auth/login", {
            "staff_id": NEW_STAFF_ID
        })
        check("Staff login with Staff ID returns 200", status3 == 200, staff_login.get("staff", {}).get("role", ""))
        STAFF_TOKEN = staff_login.get("token", "")

        # Delete the new staff
        status4, del_resp = api("DELETE", f"/api/v1/admin/staff/{NEW_STAFF_DB_ID}", headers=ADMIN_HEADERS)
        check("Delete staff returns 200", status4 == 200)

        # Verify admin still works after deletion
        status5, admin_check = api("POST", "/api/v1/admin/auth/login", {
            "email": ADMIN_EMAIL,
            "password": ADMIN_PASSWORD
        })
        check("Admin login still works AFTER staff deletion", status5 == 200, "Critical test")
else:
    warn("No non-admin staff found to test staff login")


# ─────────────────────────────────────────────────────
section("4. STUDENT MANAGEMENT")
# ─────────────────────────────────────────────────────
status, students = api("GET", "/api/v1/admin/students", headers=ADMIN_HEADERS)
check("List students returns 200", status == 200)
check("Canonical students exist", isinstance(students, list) and len(students) >= 5,
      f"{len(students) if isinstance(students, list) else 0} students")

# Check for the canonical dev students
student_list = students if isinstance(students, list) else []
aarav = next((s for s in student_list if 'NV2026-001' in s.get('uuid', '') or '001' in s.get('uuid', '')), None)
check("Aarav Sharma (NV2026-001) exists", aarav is not None)
if aarav:
    check("Aarav has assigned exam", aarav.get("assigned_exam_id") == "EXAM-2026-001")
    check("Aarav status is REGISTERED", aarav.get("status") == "REGISTERED")


# ─────────────────────────────────────────────────────
section("5. EXAM STATUS")
# ─────────────────────────────────────────────────────
status, exams = api("GET", "/api/v1/admin/exams", headers=ADMIN_HEADERS)
check("List exams returns 200", status == 200)
exam_list = exams if isinstance(exams, list) else []
exam = next((e for e in exam_list if e.get("id") == "EXAM-2026-001"), None)
check("EXAM-2026-001 exists", exam is not None)
if exam:
    check("Exam status is ACTIVE", exam.get("status") == "ACTIVE")
    now = int(time.time())
    end_time = exam.get("start_time", 0) + exam.get("duration_seconds", 0)
    remaining = end_time - now
    check("Exam has remaining time (not expired)", remaining > 0, f"{remaining//60} minutes remaining")
    check("Exam has questions configured", exam.get("total_questions", 0) >= 5)


# ─────────────────────────────────────────────────────
section("6. QUESTION VAULT")
# ─────────────────────────────────────────────────────
status, vault = api("GET", "/api/v1/admin/questions", headers=ADMIN_HEADERS)
check("Question vault endpoint returns 200", status == 200)
q_list = vault.get("questions", vault) if isinstance(vault, dict) else vault
q_list = q_list if isinstance(q_list, list) else []
check("Question vault has 10+ questions", len(q_list) >= 10, f"{len(q_list)} questions")

# Check question types
types_found = set()
for q in q_list:
    qt = q.get("question_type") or q.get("type", "")
    types_found.add(qt.lower() if qt else "")

check("MCQ questions exist", any(t in types_found for t in ["mcq", "single_choice"]))
check("Numerical questions exist", "numerical" in types_found)
check("Short answer questions exist", any(t in types_found for t in ["short_answer", "fill_in_the_blank"]))
check("True/False questions exist", "true_false" in types_found)
print(f"  --> Question types in vault: {', '.join(sorted(types_found)) or 'none'}")

# Check no undefined values in critical fields
undefined_count = sum(
    1 for q in q_list
    if not q.get("question_text_encrypted") and not q.get("text")
)
check("No questions with empty text", undefined_count == 0, f"{undefined_count} empty")


# ─────────────────────────────────────────────────────
section("7. STUDENT UUID AUTHENTICATION")
# ─────────────────────────────────────────────────────
TEST_UUID = "UUID-1788088589-NV2026-001"
status, auth_data = api("POST", "/api/v1/student/authenticate", {"identifier": TEST_UUID})
check("Student UUID authenticate returns 200", status == 200, str(auth_data.get("status", "")))
check("Authentication returns token", bool(auth_data.get("token")))
check("Authentication returns session_id", bool(auth_data.get("session_id")))
check("Authentication returns exam_id", bool(auth_data.get("exam_id")))
check("Authentication returns duration", auth_data.get("duration_seconds", 0) > 0)
check("Authentication returns exam_end_time", bool(auth_data.get("exam_end_time")))

STUDENT_TOKEN = auth_data.get("token", "")
STUDENT_SESSION_ID = auth_data.get("session_id", "")
STUDENT_HEADERS = {"Authorization": f"Bearer {STUDENT_TOKEN}"}

# Check server time for timer correctness
server_time = auth_data.get("server_time", 0)
exam_end_time = auth_data.get("exam_end_time", 0)
if server_time and exam_end_time:
    remaining_auth = exam_end_time - server_time
    check("Timer would not immediately expire (>60s remaining)", remaining_auth > 60,
          f"{remaining_auth//60} minutes remaining at auth time")


# ─────────────────────────────────────────────────────
section("8. QUESTION PAPER FETCH")
# ─────────────────────────────────────────────────────
if STUDENT_TOKEN:
    status, paper_data = api("GET", "/api/v1/student/exam", headers=STUDENT_HEADERS)
    check("Fetch paper (GET /exam) returns 200", status == 200, str(status))
    
    questions = paper_data.get("questions", [])
    check("Questions array is non-empty", len(questions) > 0, f"{len(questions)} questions returned")
    check("Question paper has 5+ questions", len(questions) >= 5, f"{len(questions)} questions")

    if questions:
        q = questions[0]
        check("First question has id", bool(q.get("id")))
        check("First question has text", bool(q.get("text")))
        check("First question has type", bool(q.get("type") or q.get("question_type")))
        check("First question has marks", q.get("marks", 0) > 0)
        
        # Check no undefined/null displayed values
        bad_count = sum(1 for q2 in questions if not q2.get("text"))
        check("No blank question text in paper", bad_count == 0, f"{bad_count} blank")

    # Check MCQ questions have options
    mcq_qs = [q for q in questions if (q.get("type") or q.get("question_type") or "").lower() in ["mcq", "single_choice", "true_false"]]
    if mcq_qs:
        opts_check = all(len(q.get("options", [])) >= 2 for q in mcq_qs)
        check("MCQ questions have options", opts_check, f"{len(mcq_qs)} MCQ questions checked")
else:
    warn("Skipping paper fetch — no student token")


# ─────────────────────────────────────────────────────
section("9. HEARTBEAT / AUTOSAVE")
# ─────────────────────────────────────────────────────
if STUDENT_TOKEN and STUDENT_SESSION_ID:
    status, hb_data = api("POST", "/api/v1/student/heartbeat", {
        "student_uuid": TEST_UUID,
        "session_id": STUDENT_SESSION_ID,
        "responses": {"1": "0"},
        "flags": {},
        "remaining_seconds": 3600
    }, headers=STUDENT_HEADERS)
    check("Heartbeat returns 200", status == 200)
    check("Heartbeat returns remaining_seconds", "remaining_seconds" in hb_data,
          str(hb_data.get("remaining_seconds", "missing")))
    check("Heartbeat remaining_seconds > 0", hb_data.get("remaining_seconds", 0) > 0)
else:
    warn("Skipping heartbeat — no student token/session")


# ─────────────────────────────────────────────────────
section("10. SUBMISSION (uses fresh UUID so it doesn't conflict)")
# ─────────────────────────────────────────────────────
# Use Sneha Reddy (NV2026-004) for submission test — hasn't submitted
SUBMIT_UUID = "UUID-1788088592-NV2026-004"
status, auth2 = api("POST", "/api/v1/student/authenticate", {"identifier": SUBMIT_UUID})
if status == 200:
    submit_token = auth2.get("token", "")
    submit_headers = {"Authorization": f"Bearer {submit_token}"}
    
    # Get paper first
    status_p, paper2 = api("GET", "/api/v1/student/exam", headers=submit_headers)
    if status_p == 200 and paper2.get("questions"):
        qs = paper2["questions"]
        # Build some answers
        answers = {}
        for q2 in qs[:5]:
            qid = str(q2["id"])
            qt = (q2.get("type") or q2.get("question_type") or "mcq").lower()
            if "mcq" in qt or "single" in qt:
                answers[qid] = "0"
            elif "true_false" in qt:
                answers[qid] = "True"
            else:
                answers[qid] = "Test answer"
        
        status_s, sub_data = api("POST", "/api/v1/student/submit", {
            "student_uuid": SUBMIT_UUID,
            "exam_id": "EXAM-2026-001",
            "answers": answers
        }, headers=submit_headers)
        check("Submission returns 200", status_s == 200, str(sub_data.get("status", "")))
        check("Submission returns receipt_hash", bool(sub_data.get("receipt_hash")))
        check("Submission result is PASS or FAIL", sub_data.get("result") in ["PASS", "FAIL"],
              str(sub_data.get("result")))
        
        # Test duplicate submission prevention
        status_dup, dup_data = api("POST", "/api/v1/student/submit", {
            "student_uuid": SUBMIT_UUID,
            "exam_id": "EXAM-2026-001",
            "answers": answers
        }, headers=submit_headers)
        check("Duplicate submission returns existing receipt (not error)", status_dup == 200,
              dup_data.get("message", ""))
        
        # Check admin can see submission
        status_subs, admin_subs = api("GET", "/api/v1/admin/submissions", headers=ADMIN_HEADERS)
        check("Admin can see submissions", status_subs == 200)
        sub_list = admin_subs if isinstance(admin_subs, list) else admin_subs.get("submissions", [])
        sneha_sub = next((s for s in sub_list if SUBMIT_UUID in str(s.get("student_uuid", ""))), None)
        check("Sneha Reddy submission visible to admin", sneha_sub is not None)
    else:
        warn("Could not fetch paper for submission test")
else:
    warn(f"Could not authenticate Sneha Reddy: {auth2}")


# ─────────────────────────────────────────────────────
section("11. FORENSIC ENDPOINT")
# ─────────────────────────────────────────────────────
status, forensic = api("POST", "/api/v1/admin/forensic/trace", {
    "leaked_text": "determine the work done in an isothermal expansion of an ideal gas."
}, headers=ADMIN_HEADERS)
check("Forensic trace endpoint responds", status in [200, 404, 409], f"status={status}")
if status == 200:
    # Actual response keys: verdict, likely_source_session, method, confidence, candidate, status
    check("Forensic returns verdict", "verdict" in forensic, str(list(forensic.keys())[:5]))
    check("Forensic has investigation status", "status" in forensic or "evidence_id" in forensic)


# ─────────────────────────────────────────────────────
section("SUMMARY")
# ─────────────────────────────────────────────────────
total = passed + failed
print(f"\n  Passed:   {passed}/{total}")
print(f"  Failed:   {failed}/{total}")
print(f"  Warnings: {warnings}")
print()

if failed == 0:
    print("  [SUCCESS] ALL CRITICAL CHECKS PASSED")
else:
    print(f"  [ATTENTION] {failed} check(s) failed")
    print("  Review the failures above and check backend logs for details")

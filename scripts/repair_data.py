# -*- coding: utf-8 -*-
import sys, io
# Force UTF-8 on Windows console to allow unicode symbols in print()
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')
"""
Zero Trust Exam Engine — Comprehensive Data Repair Script
Repairs the backend database to a clean, valid development state.

Run from the project root:
    python scripts/repair_data.py

What this script does:
  1. Resets the exam (EXAM-2026-001) to now, so it is never expired
  2. Resets the MAIN_ADMIN password to admin@1234
  3. Removes test/integration student records (keeps originals IDs 1-6 + demo-uuid-1234)
  4. Resets stale/expired student sessions
  5. Resets submitted students back to REGISTERED for retesting
  6. Ensures all original students have assigned_exam_id set
  7. Validates question vault count and exam-question links
  8. Prints a validation summary
"""

import sys
import os
import sqlite3
import time
import hashlib
import base64

# Put backend on path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(PROJECT_ROOT)  # scripts/ -> project root
sys.path.insert(0, os.path.join(PROJECT_ROOT, 'backend'))

from app.core.config import settings
from app.security import auth

DB_PATH = settings.DB_PATH
EXAM_ID = 'EXAM-2026-001'
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'admin@1234')

# UUIDs of the real development students (keep these, delete the rest)
KEEP_UUIDS = {
    'UUID-1788088589-NV2026-001',  # Aarav Sharma
    'UUID-1788088590-NV2026-002',  # Priya Patel
    'UUID-1788088591-NV2026-003',  # Rohan Gupta
    'UUID-1788088592-NV2026-004',  # Sneha Reddy
    'UUID-1788088593-NV2026-005',  # Karan Singh
    'demo-uuid-1234',              # Demo Candidate
}

def separator(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")

def ok(msg):
    print(f"  ✓ {msg}")

def warn(msg):
    print(f"  ⚠ {msg}")

def info(msg):
    print(f"  → {msg}")

def main():
    if not os.path.exists(DB_PATH):
        print(f"ERROR: Database not found at: {DB_PATH}")
        print("Start the backend at least once to initialise the database.")
        sys.exit(1)

    print(f"\nZero Trust Exam Engine — Data Repair Script")
    print(f"Database: {DB_PATH}")
    print(f"Time: {time.strftime('%Y-%m-%d %H:%M:%S')}")

    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA journal_mode=WAL')

    now = int(time.time())

    # ──────────────────────────────────────────────────────
    separator("1. RESET EXAM WINDOW")
    # ──────────────────────────────────────────────────────
    exam = db.execute(f"SELECT * FROM Exams WHERE id=?", (EXAM_ID,)).fetchone()
    if exam:
        db.execute(
            """UPDATE Exams
               SET start_time=?, login_open_time=?, duration_seconds=7200,
                   status='ACTIVE', final_5m_unlocked=0,
                   final_5m_unlocked_by=NULL, final_5m_unlocked_at=NULL
               WHERE id=?""",
            (now - 120, now - 600, EXAM_ID)
        )
        ok(f"Exam {EXAM_ID} reset. New start={now-120}, end={now+7080} (2 hours from now)")
    else:
        warn(f"Exam {EXAM_ID} not found — it will be created by the backend on next start")

    # ──────────────────────────────────────────────────────
    separator("2. RESET ADMIN PASSWORD → admin@1234")
    # ──────────────────────────────────────────────────────
    admins = db.execute("SELECT id, name, email FROM Staff_Users WHERE role='MAIN_ADMIN' AND status='active'").fetchall()
    if not admins:
        warn("No active MAIN_ADMIN found — the backend seed will create one on next start")
    for admin in admins:
        # Verify current password first
        row = db.execute("SELECT password_hash, password_salt FROM Staff_Users WHERE id=?", (admin['id'],)).fetchone()
        if row and auth.verify_password(ADMIN_PASSWORD, row['password_hash'] or '', row['password_salt'] or ''):
            ok(f"Admin '{admin['name']}' (id={admin['id']}) already has correct password")
        else:
            new_hash, new_salt = auth.hash_password(ADMIN_PASSWORD)
            db.execute("UPDATE Staff_Users SET password_hash=?, password_salt=? WHERE id=?",
                       (new_hash, new_salt, admin['id']))
            ok(f"Admin '{admin['name']}' (id={admin['id']}) password reset to admin@1234")

    # ──────────────────────────────────────────────────────
    separator("3. CLEAN TEST/INTEGRATION STUDENT RECORDS")
    # ──────────────────────────────────────────────────────
    all_students = db.execute("SELECT id, uuid, name FROM Students").fetchall()
    to_delete = []
    to_keep = []
    for s in all_students:
        if s['uuid'] in KEEP_UUIDS:
            to_keep.append(s)
        else:
            to_delete.append(s)

    info(f"Keeping {len(to_keep)} canonical students")
    info(f"Removing {len(to_delete)} test/integration student records")

    for s in to_delete:
        # Clean up dependent records first
        db.execute("DELETE FROM Generated_Papers WHERE student_uuid=?", (s['uuid'],))
        db.execute("DELETE FROM Submissions WHERE student_uuid=?", (s['uuid'],))
        db.execute("DELETE FROM Student_Sessions WHERE student_uuid=?", (s['uuid'],))
        db.execute("DELETE FROM Telemetry_Events WHERE student_uuid=?", (s['uuid'],))
        db.execute("DELETE FROM Watermark_Mapping WHERE student_uuid=?", (s['uuid'],))
        db.execute("DELETE FROM Audit_Logs WHERE student_uuid=?", (s['uuid'],))
        db.execute("DELETE FROM Students WHERE uuid=?", (s['uuid'],))

    ok(f"Removed {len(to_delete)} test student records and all their dependent data")

    # ──────────────────────────────────────────────────────
    separator("4. ENSURE CANONICAL STUDENTS ARE CORRECTLY CONFIGURED")
    # ──────────────────────────────────────────────────────
    canonical = [
        ('UUID-1788088589-NV2026-001', 'NV2026-001', 'Aarav Sharma',    'aarav@nivasha.internal',  'A-101'),
        ('UUID-1788088590-NV2026-002', 'NV2026-002', 'Priya Patel',     'priya@nivasha.internal',  'A-102'),
        ('UUID-1788088591-NV2026-003', 'NV2026-003', 'Rohan Gupta',     'rohan@nivasha.internal',  'B-201'),
        ('UUID-1788088592-NV2026-004', 'NV2026-004', 'Sneha Reddy',     'sneha@nivasha.internal',  'B-202'),
        ('UUID-1788088593-NV2026-005', 'NV2026-005', 'Karan Singh',     'karan@nivasha.internal',  'C-301'),
        ('demo-uuid-1234',             'ROLL001',    'Demo Candidate',   'demo@nivasha.internal',   'D-401'),
    ]

    for uuid_, roll_no, name, email, seat in canonical:
        exists = db.execute("SELECT id FROM Students WHERE uuid=?", (uuid_,)).fetchone()
        if exists:
            # Update to ensure exam assignment and status are correct
            db.execute(
                """UPDATE Students
                   SET assigned_exam_id=?, status='REGISTERED', name=?, email=?, seat_number=?, roll_no=?, updated_at=?
                   WHERE uuid=?""",
                (EXAM_ID, name, email, seat, roll_no, now, uuid_)
            )
            ok(f"Reset student {name} ({uuid_[:30]}...) → REGISTERED, exam={EXAM_ID}")
        else:
            # Insert missing canonical student
            db.execute(
                """INSERT INTO Students (uuid, roll_no, name, email, seat_number, assigned_exam_id, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, 'REGISTERED', ?, ?)""",
                (uuid_, roll_no, name, email, seat, EXAM_ID, now, now)
            )
            ok(f"Created missing student {name} ({uuid_[:30]}...)")

    # ──────────────────────────────────────────────────────
    separator("5. CLEAR STALE/EXPIRED STUDENT SESSIONS")
    # ──────────────────────────────────────────────────────
    # Revoke all existing sessions for canonical students so they get fresh ones
    for uuid_, *_ in canonical:
        result = db.execute(
            "UPDATE Student_Sessions SET status='REVOKED' WHERE student_uuid=? AND status='ACTIVE'",
            (uuid_,)
        )
    
    # Also purge very old sessions (older than 7 days)
    cutoff = now - (7 * 86400)
    db.execute("DELETE FROM Student_Sessions WHERE created_at < ?", (cutoff,))
    ok("Revoked all stale active sessions for canonical students")
    ok("Purged sessions older than 7 days")

    # ──────────────────────────────────────────────────────
    separator("6. CLEAN ORPHANED GENERATED PAPERS FOR CANONICAL STUDENTS")
    # ──────────────────────────────────────────────────────
    # Priya Patel (NV2026-002) already submitted — keep her submission but she can't re-exam
    # Rohan Gupta (NV2026-003) had stale submission — reset for fresh testing
    for uuid_ in ['UUID-1788088591-NV2026-003',
                  'UUID-1788088589-NV2026-001']:
        db.execute("DELETE FROM Generated_Papers WHERE student_uuid=?", (uuid_,))
        db.execute("DELETE FROM Submissions WHERE student_uuid=?", (uuid_,))
        ok(f"Reset paper + submission for {uuid_[:35]}")

    # ──────────────────────────────────────────────────────
    separator("7. VALIDATE QUESTION VAULT")
    # ──────────────────────────────────────────────────────
    q_count = db.execute("SELECT COUNT(*) FROM Question_Vault WHERE status='APPROVED'").fetchone()[0]
    eq_count = db.execute(f"SELECT COUNT(*) FROM Exam_Questions WHERE exam_id=?", (EXAM_ID,)).fetchone()[0]
    info(f"Approved questions in vault: {q_count}")
    info(f"Questions linked to {EXAM_ID}: {eq_count}")

    if q_count < 10:
        warn("Fewer than 10 questions — backend seed will add more on next start")
    else:
        ok(f"{q_count} questions in vault")

    if eq_count < 10:
        warn(f"Only {eq_count} questions linked to exam — backend seed will fix on next start")
    else:
        ok(f"{eq_count} questions linked to exam")

    # Orphaned exam_questions (pointing to non-existent vault entries)
    orphans = db.execute(
        f"""SELECT eq.question_id FROM Exam_Questions eq
            LEFT JOIN Question_Vault qv ON qv.id = eq.question_id
            WHERE eq.exam_id=? AND qv.id IS NULL""",
        (EXAM_ID,)
    ).fetchall()
    if orphans:
        warn(f"{len(orphans)} orphaned Exam_Questions entries — cleaning")
        for o in orphans:
            db.execute("DELETE FROM Exam_Questions WHERE exam_id=? AND question_id=?", (EXAM_ID, o[0]))
    else:
        ok("No orphaned exam question links")

    # ──────────────────────────────────────────────────────
    separator("8. VALIDATE STAFF")
    # ──────────────────────────────────────────────────────
    staff_rows = db.execute("SELECT id, staff_id, name, role, status FROM Staff_Users").fetchall()
    for s in staff_rows:
        ok(f"Staff [{s['role']}] {s['name']} — staff_id: {(s['staff_id'] or 'MISSING')[:20]}... status={s['status']}")

    # ──────────────────────────────────────────────────────
    separator("9. FINAL VALIDATION SUMMARY")
    # ──────────────────────────────────────────────────────
    student_count = db.execute("SELECT COUNT(*) FROM Students").fetchone()[0]
    staff_count = db.execute("SELECT COUNT(*) FROM Staff_Users").fetchone()[0]
    admin_count = db.execute("SELECT COUNT(*) FROM Staff_Users WHERE role='MAIN_ADMIN' AND status='active'").fetchone()[0]
    q_total = db.execute("SELECT COUNT(*) FROM Question_Vault").fetchone()[0]
    exam_row = db.execute(f"SELECT start_time, duration_seconds, status FROM Exams WHERE id=?", (EXAM_ID,)).fetchone()

    print()
    print(f"  Students:         {student_count}")
    print(f"  Staff:            {staff_count}")
    print(f"  Admins:           {admin_count}")
    print(f"  Questions:        {q_total}")

    if exam_row:
        end_time = exam_row['start_time'] + exam_row['duration_seconds']
        remaining = end_time - now
        print(f"  Exam status:      {exam_row['status']}")
        print(f"  Exam remaining:   {remaining//60} minutes")
    
    print()
    checks = []
    checks.append(("Admin exists with admin@1234 password", admin_count > 0))
    checks.append(("Students exist", student_count >= 5))
    checks.append(("Questions in vault", q_total >= 10))
    checks.append(("Exam is active", exam_row and exam_row['status'] == 'ACTIVE'))
    checks.append(("Exam has remaining time", exam_row and (exam_row['start_time'] + exam_row['duration_seconds']) > now))

    all_pass = True
    for label, passed in checks:
        status = "✓" if passed else "✗"
        print(f"  {status} {label}")
        if not passed:
            all_pass = False

    db.commit()
    db.close()

    print()
    if all_pass:
        print("  ✅ DATABASE REPAIR COMPLETE — All checks passed")
        print("  Start the backend: cd backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8080")
    else:
        print("  ⚠️ Some checks failed — start the backend to trigger automatic seed repair")

if __name__ == '__main__':
    main()

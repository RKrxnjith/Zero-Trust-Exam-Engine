"""
Fix two remaining data issues:
1. Remove Exam_Questions links for PENDING questions (Q#12, Q#13)
2. Fix TRUE_FALSE questions with no options (Q#27, Q#29) - add ["True","False"]
3. Normalize any student status 'active' -> 'REGISTERED'
"""
import sys, sqlite3, json
sys.path.insert(0, 'backend')
from app.core.config import settings
from app.db.database import decrypt_field, encrypt_field

DB_PATH = settings.DB_PATH
EXAM_ID = 'EXAM-2026-001'

db = sqlite3.connect(DB_PATH)
db.row_factory = sqlite3.Row

print("=== FIX #1: Remove exam links for PENDING questions ===")
pending_linked = db.execute(
    f"""SELECT eq.question_id FROM Exam_Questions eq
        JOIN Question_Vault qv ON qv.id = eq.question_id
        WHERE eq.exam_id=? AND qv.status != 'APPROVED'""",
    (EXAM_ID,)
).fetchall()
for row in pending_linked:
    db.execute("DELETE FROM Exam_Questions WHERE exam_id=? AND question_id=?", (EXAM_ID, row['question_id']))
    print(f"  Removed exam link for Q#{row['question_id']} (not APPROVED)")
if not pending_linked:
    print("  No pending exam links found")

print("\n=== FIX #2: Add options to TRUE_FALSE questions ===")
# Uppercase TRUE_FALSE type may have no options set
tf_questions = db.execute(
    "SELECT id, question_type, options_json_encrypted FROM Question_Vault WHERE UPPER(question_type)='TRUE_FALSE'"
).fetchall()
for q in tf_questions:
    opts_raw = decrypt_field(q['options_json_encrypted'] or '')
    try:
        opts = json.loads(opts_raw) if opts_raw else []
    except:
        opts = []
    if len(opts) < 2:
        new_opts_enc = encrypt_field('["True", "False"]')
        db.execute("UPDATE Question_Vault SET options_json_encrypted=? WHERE id=?", (new_opts_enc, q['id']))
        print(f"  Fixed Q#{q['id']} ({q['question_type']}) — added [True, False] options")
    else:
        print(f"  Q#{q['id']} already has options: {opts}")

print("\n=== FIX #3: Normalize student status ===")
# Any student with status 'active' (staff-like) should be 'REGISTERED'
bad_status = db.execute(
    "SELECT id, uuid, name, status FROM Students WHERE status NOT IN ('REGISTERED', 'SUBMITTED', 'DISABLED', 'LOCKED', 'EXAM_IN_PROGRESS')"
).fetchall()
for s in bad_status:
    db.execute("UPDATE Students SET status='REGISTERED' WHERE id=?", (s['id'],))
    print(f"  Normalized {s['name']}: '{s['status']}' -> 'REGISTERED'")
if not bad_status:
    print("  All student statuses are valid")

print("\n=== FINAL VERIFICATION ===")
# Question count
q_approved = db.execute("SELECT COUNT(*) as c FROM Question_Vault WHERE status='APPROVED'").fetchone()['c']
q_linked = db.execute(f"SELECT COUNT(*) as c FROM Exam_Questions WHERE exam_id=?", (EXAM_ID,)).fetchone()['c']
print(f"  APPROVED questions: {q_approved}")
print(f"  Exam-linked questions: {q_linked}")

# Check TRUE_FALSE options
tf = db.execute("SELECT id, options_json_encrypted FROM Question_Vault WHERE UPPER(question_type)='TRUE_FALSE'").fetchall()
for q in tf:
    opts = json.loads(decrypt_field(q['options_json_encrypted'] or '') or '[]')
    status_flag = "OK" if len(opts) >= 2 else "STILL BROKEN"
    print(f"  TRUE_FALSE Q#{q['id']}: {len(opts)} options [{status_flag}]")

# Student statuses
students = db.execute("SELECT name, status FROM Students").fetchall()
for s in students:
    print(f"  {s['name']}: {s['status']}")

db.commit()
db.close()
print("\n[DONE]")

"""
Re-encrypt questions that have corrupt/wrong-key encrypted fields.
These questions were encrypted with a different TDE key — we'll replace them
with freshly encrypted canonical data using the current active key.
"""
import sys, sqlite3, json, os
sys.path.insert(0, 'backend')
from app.core.config import settings
from app.db.database import decrypt_field, encrypt_field

DB_PATH = settings.DB_PATH

# Questions that fail to decrypt with the current key
# We need to replace their encrypted fields with re-encrypted versions.
# We know their content from the original seed data (or we can fetch what was
# stored in plaintext via the question text fields from other sources).

# First: detect all questions that fail to decrypt
db = sqlite3.connect(DB_PATH)
db.row_factory = sqlite3.Row

all_q = db.execute('SELECT * FROM Question_Vault ORDER BY id').fetchall()

fail_ids = []
ok_ids = []
for r in all_q:
    text = decrypt_field(r['question_text_encrypted'] or '')
    if text:
        ok_ids.append(r['id'])
    else:
        fail_ids.append(r['id'])

print(f"Questions with correct key: {len(ok_ids)} — IDs: {ok_ids}")
print(f"Questions with WRONG key:   {len(fail_ids)} — IDs: {fail_ids}")

if not fail_ids:
    print("\nAll questions decrypt correctly — nothing to fix!")
    db.close()
    sys.exit(0)

print(f"\nWill delete and re-create {len(fail_ids)} questions with current TDE key...")

# These are the known canonical questions (from the original seed data).
# The seed only created IDs 1-11 originally; IDs 12+ were added via admin dashboard.
# We must re-create 1-11 from seed knowledge and delete 12+ (or mark PENDING for re-entry).

CANONICAL_QUESTIONS = {
    1:  ("Physics", "Thermodynamics", 0.4, "MCQ", 2, 90,
         "determine the work done in an isothermal expansion of an ideal gas.",
         '["W = nRT ln(V2/V1)", "W = nR(T2-T1)", "W = 0", "W = P(V2-V1)"]',
         "W = nRT ln(V2/V1)", "Work in isothermal process is given by nRT ln(V2/V1)", "APPROVED", 0),
    2:  ("Physics", "Electromagnetism", 0.6, "single_choice", 2, 120,
         "calculate the magnetic force on a moving charge in a uniform magnetic field.",
         '["F = q(v x B)", "F = qE", "F = m(v^2/r)", "F = I(L x B)"]',
         "F = q(v x B)", "Lorentz magnetic force equation", "APPROVED", 0),
    3:  ("Mathematics", "Calculus", 0.5, "numerical", 3, 150,
         "compute the derivative of f(x) = x^3 - 3x + 5 at x = 2.",
         '[]', "9", "f'(x) = 3x^2 - 3. At x=2, 3(4)-3 = 9", "APPROVED", 0),
    4:  ("Mathematics", "Linear Algebra", 0.7, "multiple_choice", 3, 180,
         "identify the orthogonal matrix property among the following options.",
         '["Matrix with A^T = A^-1", "Matrix with det(A) = 1 or -1", "Matrix with det(A) = 0", "Matrix with A^T = A"]',
         "Matrix with A^T = A^-1", "Orthogonal matrices satisfy A^T * A = I, hence A^T = A^-1", "APPROVED", 0),
    5:  ("Computer Science", "Algorithms", 0.5, "MCQ", 2, 90,
         "explain the time complexity of QuickSort in the average case.",
         '["O(N log N)", "O(N^2)", "O(N)", "O(log N)"]',
         "O(N log N)", "Average partitioning yields O(N log N)", "APPROVED", 0),
    6:  ("Computer Science", "Data Structures", 0.3, "true_false", 1, 45,
         "evaluate whether a Binary Search Tree always guarantees O(log N) search time without balancing.",
         '["True", "False"]', "False",
         "An unbalanced BST can degenerate into a linked list with O(N) search time", "APPROVED", 0),
    7:  ("Computer Science", "Operating Systems", 0.8, "short_answer", 3, 180,
         "describe the primary condition required for a deadlock to occur in a multi-threaded system.",
         '[]', "Mutual exclusion, Hold and wait, No preemption, and Circular wait.",
         "Coffman conditions", "APPROVED", 0),
    8:  ("Logical Reasoning", "Deductive Logic", 0.4, "single_choice", 2, 60,
         "analyze the syllogism: All A are B. All B are C. Therefore, all A are C.",
         '["Valid", "Invalid", "Ambiguous", "Incomplete"]',
         "Valid", "Direct transitive syllogistic deduction", "APPROVED", 0),
    9:  ("Logical Reasoning", "Patterns", 0.3, "numerical", 2, 60,
         "estimate the next number in the series: 2, 6, 12, 20, 30, ?",
         '[]', "42", "Pattern is n*(n+1): 1*2=2, 2*3=6, 3*4=12, 4*5=20, 5*6=30, 6*7=42", "APPROVED", 0),
    10: ("Physics", "Optics", 0.6, "long_answer", 4, 240,
         "compare the focal length of a convex lens in air versus when immersed in water.",
         '[]', "Focal length increases in water due to smaller relative refractive index.",
         "Lens maker's formula gives lower refractive contrast in water", "APPROVED", 1),
    11: ("Cybersecurity", "Zero Trust", 0.7, "fill_in_the_blank", 3, 120,
         "In Zero Trust Architecture, the core mantra is 'Never Trust, Always ________'.",
         '[]', "Verify", "Zero Trust fundamental tenet", "APPROVED", 1),
}

# For questions that have no known canonical content (ID >= 12), 
# check if any were added via admin. We look at the raw encrypted fields.
for qid in fail_ids:
    r = db.execute('SELECT * FROM Question_Vault WHERE id=?', (qid,)).fetchone()
    if qid in CANONICAL_QUESTIONS:
        q = CANONICAL_QUESTIONS[qid]
        # Re-encrypt with current key
        db.execute(
            """UPDATE Question_Vault
               SET subject=?, topic=?, irt_difficulty=?, question_type=?, marks=?, estimated_time_seconds=?,
                   question_text_encrypted=?, options_json_encrypted=?, correct_answer_encrypted=?,
                   explanation_encrypted=?, status=?, is_final_release=?, created_by='Dr. Meera Rao'
               WHERE id=?""",
            (q[0], q[1], q[2], q[3], q[4], q[5],
             encrypt_field(q[6]), encrypt_field(q[7]), encrypt_field(q[8]),
             encrypt_field(q[9]), q[10], q[11], qid)
        )
        print(f"  [OK] Re-encrypted Q#{qid} '{q[6][:50]}...'")
    else:
        # Unknown question (ID >= 12) added via admin with old TDE key
        # We cannot recover the content — mark it as PENDING for re-entry
        db.execute("UPDATE Question_Vault SET status='PENDING' WHERE id=?", (qid,))
        print(f"  [!!] Q#{qid} — unknown origin, content unrecoverable. Set to PENDING.")
        print(f"      (An admin must re-enter this question via the dashboard)")

db.commit()

# Final verification
print("\n--- FINAL VERIFICATION ---")
all_q2 = db.execute('SELECT id, status FROM Question_Vault ORDER BY id').fetchall()
ok2 = 0
fail2 = 0
for r in all_q2:
    row = db.execute('SELECT question_text_encrypted FROM Question_Vault WHERE id=?', (r['id'],)).fetchone()
    text = decrypt_field(row['question_text_encrypted'] or '')
    if text:
        ok2 += 1
    else:
        fail2 += 1
        print(f"  STILL BROKEN: Q#{r['id']}")

print(f"Questions decrypting OK: {ok2}")
print(f"Questions still broken: {fail2}")
db.close()

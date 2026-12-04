import sys, sqlite3, json, time
sys.path.insert(0, 'backend')
from app.core.config import settings

db = sqlite3.connect(settings.DB_PATH)
db.row_factory = sqlite3.Row

now = int(time.time())
print('NOW:', now)

# Check exam expiry
exam = db.execute("SELECT * FROM Exams WHERE id='EXAM-2026-001'").fetchone()
if exam:
    start = exam['start_time']
    dur = exam['duration_seconds']
    end = start + dur
    print(f'Exam start: {start}, duration: {dur}s, end: {end}')
    print(f'Exam EXPIRED by: {now - end} seconds ({(now-end)//3600} hours)')
    print(f'Status: {exam["status"]}')

# Check students
print('\n--- STUDENTS ---')
students = db.execute('SELECT id, uuid, roll_no, name, status, assigned_exam_id FROM Students').fetchall()
for s in students:
    print(dict(s))

# Check staff
print('\n--- STAFF ---')
staff = db.execute('SELECT id, staff_id, name, role, status, password_hash, credential_hash FROM Staff_Users').fetchall()
for s in staff:
    d = dict(s)
    d['password_hash'] = (d['password_hash'] or '')[:20]+'...' if d['password_hash'] else None
    d['credential_hash'] = (d['credential_hash'] or '')[:20]+'...' if d['credential_hash'] else None
    print(d)

# Check admin token
with open(settings.ADMIN_TOKEN_FILE) as f:
    token = f.read().strip()
print('\nAdmin token (first 20 chars):', token[:20]+'...')
print('Admin token file:', settings.ADMIN_TOKEN_FILE)

# Check questions count
qcount = db.execute('SELECT COUNT(*) as c FROM Question_Vault').fetchone()['c']
print('\nQuestion Vault count:', qcount)

eqcount = db.execute("SELECT COUNT(*) as c FROM Exam_Questions WHERE exam_id='EXAM-2026-001'").fetchone()['c']
print('Exam questions count:', eqcount)

# Check generated papers
papers = db.execute('SELECT student_uuid, exam_id, created_at FROM Generated_Papers').fetchall()
print('\n--- GENERATED PAPERS ---')
for p in papers:
    print(dict(p))

# Check submissions
subs = db.execute('SELECT id, student_uuid, exam_id, score, result FROM Submissions').fetchall()
print('\n--- SUBMISSIONS ---')
for s in subs:
    print(dict(s))

# Check sessions
sessions = db.execute('SELECT id, student_uuid, exam_id, status, expires_at FROM Student_Sessions ORDER BY created_at DESC LIMIT 10').fetchall()
print('\n--- STUDENT SESSIONS (recent 10) ---')
for s in sessions:
    d = dict(s)
    d['expired_ago'] = now - d['expires_at']
    print(d)

db.close()

import aiosqlite
import json
import time
import base64
import os
import hashlib
import uuid
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.core.config import settings
from app.services import audit
from app.security import auth

def encrypt_field(text: str) -> str:
    if not text:
        return ""
    aesgcm = AESGCM(settings.SQLITE_TDE_KEY)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, text.encode('utf-8'), None)
    return base64.b64encode(nonce + ciphertext).decode('utf-8')

def decrypt_field(encoded_text: str) -> str:
    if not encoded_text:
        return ""
    try:
        data = base64.b64decode(encoded_text)
        nonce = data[:12]
        ciphertext = data[12:]
        aesgcm = AESGCM(settings.SQLITE_TDE_KEY)
        return aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')
    except Exception:
        return ""

async def _safe_add_column(db, table: str, column_def: str):
    try:
        await db.execute(f"ALTER TABLE {table} ADD COLUMN {column_def}")
    except Exception:
        pass # Column already exists

async def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(settings.DB_PATH)), exist_ok=True)
    async with aiosqlite.connect(settings.DB_PATH) as db:
        await db.execute('PRAGMA foreign_keys=ON')
        await db.execute('PRAGMA journal_mode=WAL')
        
        # --- Identity Domain ---
        await db.execute('''CREATE TABLE IF NOT EXISTS Students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uuid TEXT UNIQUE,
            roll_no TEXT UNIQUE,
            name TEXT,
            email TEXT,
            seat_number TEXT DEFAULT 'A-101',
            assigned_exam_id TEXT DEFAULT 'EXAM-2026-001',
            status TEXT DEFAULT 'REGISTERED',
            cached_state_json TEXT,
            created_at INTEGER,
            updated_at INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Staff_Users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            staff_id TEXT UNIQUE,
            name TEXT,
            email TEXT,
            phone TEXT,
            role TEXT,
            status TEXT DEFAULT 'active',
            risk_score INTEGER DEFAULT 0,
            last_seen INTEGER,
            created_at INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Staff_Sessions (
            id TEXT PRIMARY KEY,
            token_hash TEXT UNIQUE NOT NULL,
            staff_user_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            revoked_at INTEGER,
            FOREIGN KEY(staff_user_id) REFERENCES Staff_Users(id)
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Student_Sessions (
            id TEXT PRIMARY KEY,
            token_hash TEXT UNIQUE NOT NULL,
            student_uuid TEXT NOT NULL,
            exam_id TEXT NOT NULL,
            status TEXT DEFAULT 'ACTIVE',
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            FOREIGN KEY(student_uuid) REFERENCES Students(uuid)
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Reviewer_Assignments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reviewer_id INTEGER,
            reviewer_name TEXT,
            question_ids TEXT,
            access_status TEXT,
            last_viewed INTEGER,
            risk_score INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Risk_Events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            staff_user_id INTEGER,
            staff_name TEXT,
            role TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            trigger_reason TEXT,
            action_taken TEXT,
            timestamp INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Blocked_Actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            staff_user_id INTEGER,
            staff_name TEXT,
            attempted_action TEXT,
            reason_blocked TEXT,
            policy_rule TEXT,
            timestamp INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Staff_Audit_Logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            staff_user_id INTEGER,
            staff_name TEXT,
            role TEXT,
            event TEXT,
            question_id INTEGER,
            session_id TEXT,
            trace_token TEXT,
            timestamp INTEGER
        )''')

        # --- Exam Domain ---
        await db.execute('''CREATE TABLE IF NOT EXISTS Question_Vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject TEXT,
            topic TEXT,
            irt_difficulty REAL DEFAULT 0.5,
            question_type TEXT DEFAULT 'MCQ',
            marks INTEGER DEFAULT 2,
            estimated_time_seconds INTEGER DEFAULT 90,
            question_text_encrypted TEXT,
            options_json_encrypted TEXT,
            correct_answer_encrypted TEXT,
            explanation_encrypted TEXT,
            status TEXT DEFAULT 'APPROVED',
            is_final_release INTEGER DEFAULT 0,
            created_by TEXT,
            reviewed_by TEXT,
            created_at INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Exams (
            id TEXT PRIMARY KEY,
            title TEXT,
            start_time INTEGER,
            login_open_time INTEGER,
            duration_seconds INTEGER DEFAULT 3600,
            total_questions INTEGER DEFAULT 10,
            total_marks INTEGER DEFAULT 25,
            unlock_policy TEXT DEFAULT 'controller_required',
            final_5m_unlocked INTEGER DEFAULT 0,
            final_5m_unlocked_by TEXT,
            final_5m_unlocked_at INTEGER,
            status TEXT DEFAULT 'ACTIVE',
            created_at INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Exam_Questions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            exam_id TEXT,
            question_id INTEGER,
            is_final_release INTEGER DEFAULT 0,
            sequence_order INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Generated_Papers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_uuid TEXT,
            exam_id TEXT DEFAULT 'EXAM-2026-001',
            paper_json TEXT,
            honeytoken_answers_json TEXT,
            created_at INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Telemetry_Events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_uuid TEXT,
            session_id TEXT,
            event_type TEXT,
            severity TEXT,
            detail TEXT,
            timestamp INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Security_Policy (
            event_type TEXT PRIMARY KEY,
            risk_weight INTEGER NOT NULL,
            severity TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Audit_Logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp INTEGER,
            actor_type TEXT DEFAULT 'student',
            actor_id TEXT,
            event_type TEXT,
            student_uuid TEXT,
            exam_id TEXT,
            detail TEXT,
            severity TEXT,
            signature TEXT
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_uuid TEXT,
            exam_id TEXT DEFAULT 'EXAM-2026-001',
            score REAL,
            total_marks REAL DEFAULT 25,
            percentage REAL DEFAULT 0,
            receipt_hash TEXT,
            receipt_json TEXT,
            submitted_at INTEGER,
            auto_submitted INTEGER DEFAULT 0
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Responses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            student_uuid TEXT NOT NULL,
            exam_id TEXT NOT NULL,
            responses_encrypted TEXT NOT NULL,
            flags_encrypted TEXT,
            current_question INTEGER DEFAULT 0,
            saved_at INTEGER NOT NULL,
            UNIQUE(session_id)
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Watermark_Mapping (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            exam_id TEXT,
            student_uuid TEXT,
            question_id INTEGER,
            watermark_id TEXT,
            generation_timestamp INTEGER
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Payloads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            envelope BLOB NOT NULL,
            payload_hash TEXT UNIQUE NOT NULL,
            rsa_signature TEXT NOT NULL,
            published_by TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )''')

        await db.execute('''CREATE TABLE IF NOT EXISTS Question_Versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            question_id INTEGER NOT NULL,
            version_number INTEGER NOT NULL,
            snapshot_json TEXT NOT NULL,
            changed_by TEXT NOT NULL,
            changed_at INTEGER NOT NULL,
            UNIQUE(question_id, version_number),
            FOREIGN KEY(question_id) REFERENCES Question_Vault(id) ON DELETE CASCADE
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS Question_Reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            question_id INTEGER NOT NULL,
            reviewer_id TEXT NOT NULL,
            decision TEXT NOT NULL CHECK(decision IN ('APPROVED','REJECTED')),
            comments TEXT,
            reviewed_at INTEGER NOT NULL,
            FOREIGN KEY(question_id) REFERENCES Question_Vault(id) ON DELETE CASCADE
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS Forensic_Evidence (
            evidence_id TEXT PRIMARY KEY,
            input_type TEXT NOT NULL,
            integrity_hash TEXT NOT NULL,
            submitted_by TEXT NOT NULL,
            submitted_at INTEGER NOT NULL,
            status TEXT NOT NULL
        )''')
        await db.execute('''CREATE TABLE IF NOT EXISTS Forensic_Analysis_Results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id TEXT NOT NULL,
            result_json TEXT NOT NULL,
            confidence REAL NOT NULL,
            method TEXT NOT NULL,
            analyzed_at INTEGER NOT NULL,
            operator_id TEXT NOT NULL,
            FOREIGN KEY(evidence_id) REFERENCES Forensic_Evidence(evidence_id) ON DELETE RESTRICT
        )''')
        for statement in (
            'CREATE INDEX IF NOT EXISTS idx_students_exam ON Students(assigned_exam_id)',
            'CREATE INDEX IF NOT EXISTS idx_sessions_student_exam ON Student_Sessions(student_uuid, exam_id)',
            'CREATE INDEX IF NOT EXISTS idx_questions_status_subject ON Question_Vault(status, subject)',
            'CREATE INDEX IF NOT EXISTS idx_exam_questions_exam ON Exam_Questions(exam_id, sequence_order)',
            'CREATE INDEX IF NOT EXISTS idx_submissions_student_exam ON Submissions(student_uuid, exam_id)',
            'CREATE INDEX IF NOT EXISTS idx_audit_timestamp_type ON Audit_Logs(timestamp, event_type)',
            'CREATE INDEX IF NOT EXISTS idx_forensic_evidence_hash ON Forensic_Evidence(integrity_hash)'
        ):
            await db.execute(statement)

        # Run schema migrations for existing columns if needed
        await _safe_add_column(db, "Students", "email TEXT")
        await _safe_add_column(db, "Students", "seat_number TEXT DEFAULT 'A-101'")
        await _safe_add_column(db, "Students", "assigned_exam_id TEXT DEFAULT 'EXAM-2026-001'")
        await _safe_add_column(db, "Students", "created_at INTEGER")
        await _safe_add_column(db, "Staff_Users", "password_hash TEXT")
        await _safe_add_column(db, "Staff_Users", "password_salt TEXT")
        await _safe_add_column(db, "Staff_Users", "credential_hash TEXT")
        await _safe_add_column(db, "Staff_Users", "staff_id TEXT")
        await _safe_add_column(db, "Staff_Users", "phone TEXT")
        await _safe_add_column(db, "Staff_Users", "email TEXT")
        await _safe_add_column(db, "Staff_Users", "status TEXT DEFAULT 'active'")
        await _safe_add_column(db, "Staff_Users", "created_at INTEGER")
        cursor = await db.execute("SELECT id, staff_id FROM Staff_Users WHERE staff_id LIKE 'STAFF-********%' OR staff_id IS NULL OR trim(staff_id) = ''")
        for row in await cursor.fetchall():
            new_id = "STAFF-" + str(uuid.uuid4()).upper()
            await db.execute("UPDATE Staff_Users SET staff_id = ?, credential_hash = ? WHERE id = ?",
                             (new_id, hashlib.sha256(new_id.encode('utf-8')).hexdigest(), row[0]))
        await db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_staff_users_staff_id ON Staff_Users(staff_id)")
        cursor = await db.execute("SELECT id, staff_id FROM Staff_Users WHERE credential_hash IS NULL OR trim(credential_hash) = ''")
        for row in await cursor.fetchall():
            if row[1]:
                full_id = row[1]
                await db.execute("UPDATE Staff_Users SET credential_hash = ? WHERE id = ?",
                                 (hashlib.sha256(full_id.encode('utf-8')).hexdigest(), row[0]))
        await _safe_add_column(db, "Question_Vault", "explanation_encrypted TEXT")
        await _safe_add_column(db, "Question_Vault", "status TEXT DEFAULT 'APPROVED'")
        await _safe_add_column(db, "Question_Vault", "is_final_release INTEGER DEFAULT 0")
        await _safe_add_column(db, "Question_Vault", "created_by TEXT")
        await _safe_add_column(db, "Question_Vault", "reviewed_by TEXT")
        await _safe_add_column(db, "Question_Vault", "created_at INTEGER")
        await _safe_add_column(db, "Exams", "allowed_question_types_json TEXT")
        await _safe_add_column(db, "Exams", "selection_rules_json TEXT")
        await _safe_add_column(db, "Generated_Papers", "exam_id TEXT DEFAULT 'EXAM-2026-001'")
        await _safe_add_column(db, "Submissions", "exam_id TEXT DEFAULT 'EXAM-2026-001'")
        await _safe_add_column(db, "Submissions", "total_marks REAL DEFAULT 25")
        await _safe_add_column(db, "Submissions", "percentage REAL DEFAULT 0")
        await _safe_add_column(db, "Submissions", "auto_submitted INTEGER DEFAULT 0")
        await _safe_add_column(db, "Submissions", "responses_encrypted TEXT")
        await _safe_add_column(db, "Submissions", "correct_count INTEGER DEFAULT 0")
        await _safe_add_column(db, "Submissions", "wrong_count INTEGER DEFAULT 0")
        await _safe_add_column(db, "Submissions", "unanswered_count INTEGER DEFAULT 0")
        await _safe_add_column(db, "Submissions", "result TEXT")
        await _safe_add_column(db, "Submissions", "receipt_signature TEXT")
        # A submission is an immutable attempt snapshot.  This keeps the last
        # saved review markers available after its live session has ended.
        await _safe_add_column(db, "Submissions", "review_flags_encrypted TEXT")
        await _safe_add_column(db, "Audit_Logs", "actor_type TEXT DEFAULT 'student'")
        await _safe_add_column(db, "Audit_Logs", "actor_id TEXT")
        await _safe_add_column(db, "Audit_Logs", "exam_id TEXT")
        await _safe_add_column(db, "Telemetry_Events", "risk_score INTEGER DEFAULT 0")
        await _safe_add_column(db, "Telemetry_Events", "anomaly_score REAL DEFAULT 0")

        # Older builds did not constrain exam/question links. Keep the first
        # configured sequence for each pair, remove only duplicate links, then
        # enforce the invariant for all future writes.
        await db.execute('''DELETE FROM Exam_Questions
            WHERE id NOT IN (
                SELECT MIN(id) FROM Exam_Questions GROUP BY exam_id, question_id
            )''')
        await db.execute('''CREATE UNIQUE INDEX IF NOT EXISTS
            idx_exam_questions_unique_question ON Exam_Questions(exam_id, question_id)''')

        bootstrap_password = os.environ.get("BOOTSTRAP_ADMIN_PASSWORD")
        if bootstrap_password:
            cursor = await db.execute("SELECT COUNT(*) FROM Staff_Users WHERE role = 'MAIN_ADMIN'")
            if (await cursor.fetchone())[0] == 0:
                password_hash, password_salt = auth.hash_password(bootstrap_password)
                now = int(time.time())
                await db.execute('''INSERT INTO Staff_Users
                    (staff_id, name, email, role, status, risk_score, last_seen, created_at, password_hash, password_salt)
                    VALUES (?, ?, ?, 'MAIN_ADMIN', 'active', 0, ?, ?, ?, ?)''',
                    ("STAFF-" + str(uuid.uuid4()).upper(), os.environ.get("BOOTSTRAP_ADMIN_NAME", "System Administrator"),
                     os.environ.get("BOOTSTRAP_ADMIN_EMAIL", "admin@localhost"), now, now,
                     password_hash, password_salt))

        now = int(time.time())
        default_policy = {
            "focus_loss": (10, "MEDIUM"), "window_blur": (10, "MEDIUM"),
            "clipboard_attempt": (25, "HIGH"), "shortcut_attempt": (15, "HIGH"),
            "print_attempt": (20, "HIGH"), "devtools_attempt": (30, "CRITICAL"),
            "devtools_opened": (30, "CRITICAL"), "screen_capture_attempt": (25, "HIGH"),
        }
        for event_type, (weight, severity) in default_policy.items():
            await db.execute('''INSERT OR IGNORE INTO Security_Policy
                (event_type, risk_weight, severity, updated_at) VALUES (?, ?, ?, ?)''',
                (event_type, weight, severity, now))

        await db.commit()

# The canonical development admin password.  This value is used both when
# seeding a fresh database and when migrating existing development records.
_DEV_ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Nivasha-Dev-2026!")

async def seed_demo_data():
    if not settings.IS_DEVELOPMENT:
        return
    async with aiosqlite.connect(settings.DB_PATH) as db:
        now = int(time.time())
        # Keep the primary development fixture repeatable across local test runs.
        await db.execute("UPDATE Students SET status = 'REGISTERED' WHERE uuid = 'UUID-1788088589-NV2026-001'")
        await db.execute("DELETE FROM Submissions WHERE student_uuid = 'UUID-1788088589-NV2026-001'")
        await db.execute("DELETE FROM Generated_Papers WHERE student_uuid = 'UUID-1788088589-NV2026-001'")

        # Ensure default exam exists
        cursor = await db.execute('SELECT COUNT(*) FROM Exams')
        if (await cursor.fetchone())[0] == 0:
            await db.execute('''INSERT INTO Exams 
                (id, title, start_time, login_open_time, duration_seconds, total_questions, total_marks, unlock_policy, final_5m_unlocked, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                ("EXAM-2026-001", "Zero Trust Advanced Security Assessment 2026", 
                 now - 120, now - 600, 7200, 10, 25, "controller_required", 0, "ACTIVE", now - 3600))
        else:
            # Development: ALWAYS refresh the exam to now on every backend startup.
            # This ensures the exam is never permanently expired between server restarts,
            # regardless of how long the server was down.
            await db.execute('''UPDATE Exams SET start_time = ?, login_open_time = ?, duration_seconds = 7200,
                final_5m_unlocked = 0, final_5m_unlocked_by = NULL, final_5m_unlocked_at = NULL, status = 'ACTIVE'
                WHERE id = 'EXAM-2026-001' ''',
                (now - 120, now - 600))

        # Check questions count
        cursor = await db.execute('SELECT COUNT(*) FROM Question_Vault')
        if (await cursor.fetchone())[0] == 0:
            questions_data = [
                (1, "Physics", "Thermodynamics", 0.4, "MCQ", 2, 90, 
                 "determine the work done in an isothermal expansion of an ideal gas.", 
                 '["W = nRT ln(V2/V1)", "W = nR(T2-T1)", "W = 0", "W = P(V2-V1)"]', 
                 "W = nRT ln(V2/V1)", "Work in isothermal process is given by nRT ln(V2/V1)", "APPROVED", 0),
                (2, "Physics", "Electromagnetism", 0.6, "single_choice", 2, 120, 
                 "calculate the magnetic force on a moving charge in a uniform magnetic field.", 
                 '["F = q(v x B)", "F = qE", "F = m(v^2/r)", "F = I(L x B)"]', 
                 "F = q(v x B)", "Lorentz magnetic force equation", "APPROVED", 0),
                (3, "Mathematics", "Calculus", 0.5, "numerical", 3, 150, 
                 "compute the derivative of f(x) = x^3 - 3x + 5 at x = 2.", 
                 '[]', "9", "f'(x) = 3x^2 - 3. At x=2, 3(4)-3 = 9", "APPROVED", 0),
                (4, "Mathematics", "Linear Algebra", 0.7, "multiple_choice", 3, 180, 
                 "identify the orthogonal matrix property among the following options.", 
                 '["Matrix with A^T = A^-1", "Matrix with det(A) = 1 or -1", "Matrix with det(A) = 0", "Matrix with A^T = A"]', 
                 "Matrix with A^T = A^-1", "Orthogonal matrices satisfy A^T * A = I, hence A^T = A^-1", "APPROVED", 0),
                (5, "Computer Science", "Algorithms", 0.5, "MCQ", 2, 90, 
                 "explain the time complexity of QuickSort in the average case.", 
                 '["O(N log N)", "O(N^2)", "O(N)", "O(log N)"]', 
                 "O(N log N)", "Average partitioning yields O(N log N)", "APPROVED", 0),
                (6, "Computer Science", "Data Structures", 0.3, "true_false", 1, 45, 
                 "evaluate whether a Binary Search Tree always guarantees O(log N) search time without balancing.", 
                 '["True", "False"]', "False", "An unbalanced BST can degenerate into a linked list with O(N) search time", "APPROVED", 0),
                (7, "Computer Science", "Operating Systems", 0.8, "short_answer", 3, 180, 
                 "describe the primary condition required for a deadlock to occur in a multi-threaded system.", 
                 '[]', "Mutual exclusion, Hold and wait, No preemption, and Circular wait.", "Coffman conditions", "APPROVED", 0),
                (8, "Logical Reasoning", "Deductive Logic", 0.4, "single_choice", 2, 60, 
                 "analyze the syllogism: All A are B. All B are C. Therefore, all A are C.", 
                 '["Valid", "Invalid", "Ambiguous", "Incomplete"]', "Valid", "Direct transitive syllogistic deduction", "APPROVED", 0),
                (9, "Logical Reasoning", "Patterns", 0.3, "numerical", 2, 60, 
                 "estimate the next number in the series: 2, 6, 12, 20, 30, ?", 
                 '[]', "42", "Pattern is n*(n+1): 1*2=2, 2*3=6, 3*4=12, 4*5=20, 5*6=30, 6*7=42", "APPROVED", 0),
                (10, "Physics", "Optics", 0.6, "long_answer", 4, 240, 
                 "compare the focal length of a convex lens in air versus when immersed in water.", 
                 '[]', "Focal length increases in water due to smaller relative refractive index.", 
                 "Lens maker's formula gives lower refractive contrast in water", "APPROVED", 1), # Marked for Final 5m Release
                (11, "Cybersecurity", "Zero Trust", 0.7, "fill_in_the_blank", 3, 120,
                 "In Zero Trust Architecture, the core mantra is 'Never Trust, Always ________'.",
                 '[]', "Verify", "Zero Trust fundamental tenet", "APPROVED", 1) # Marked for Final 5m Release
            ]

            for q in questions_data:
                await db.execute('''INSERT INTO Question_Vault 
                    (id, subject, topic, irt_difficulty, question_type, marks, estimated_time_seconds,
                    question_text_encrypted, options_json_encrypted, correct_answer_encrypted, explanation_encrypted, status, is_final_release, created_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''', 
                    (q[0], q[1], q[2], q[3], q[4], q[5], q[6], 
                     encrypt_field(q[7]), encrypt_field(q[8]), encrypt_field(q[9]), encrypt_field(q[10]), q[11], q[12], 'Dr. Meera Rao', now))
                
                # Link to default exam
                await db.execute('''INSERT INTO Exam_Questions (exam_id, question_id, is_final_release, sequence_order)
                    VALUES (?, ?, ?, ?)''', ("EXAM-2026-001", q[0], q[12], q[0]))

        # Check students count
        cursor = await db.execute('SELECT COUNT(*) FROM Students')
        if (await cursor.fetchone())[0] == 0:
            students_data = [
                ("UUID-1788088589-NV2026-001", "NV2026-001", "Aarav Sharma", "aarav@nivasha.internal", "A-101", "EXAM-2026-001", "REGISTERED", now),
                ("UUID-1788088590-NV2026-002", "NV2026-002", "Priya Patel", "priya@nivasha.internal", "A-102", "EXAM-2026-001", "REGISTERED", now - 120),
                ("UUID-1788088591-NV2026-003", "NV2026-003", "Rohan Gupta", "rohan@nivasha.internal", "B-201", "EXAM-2026-001", "REGISTERED", now - 300),
                ("UUID-1788088592-NV2026-004", "NV2026-004", "Sneha Reddy", "sneha@nivasha.internal", "B-202", "EXAM-2026-001", "REGISTERED", now - 600),
                ("UUID-1788088593-NV2026-005", "NV2026-005", "Karan Singh", "karan@nivasha.internal", "C-301", "EXAM-2026-001", "REGISTERED", now - 45),
                ("demo-uuid-1234", "ROLL001", "Demo Candidate", "demo@nivasha.internal", "D-401", "EXAM-2026-001", "REGISTERED", now)
            ]
            
            for s in students_data:
                await db.execute('''INSERT INTO Students (uuid, roll_no, name, email, seat_number, assigned_exam_id, status, created_at, updated_at) 
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[7]))

        # Check Staff count
        # Migration: patch NULL created_by on all existing questions so QUESTION_CREATOR role can see them.
        await db.execute(
            "UPDATE Question_Vault SET created_by = 'Dr. Meera Rao' WHERE created_by IS NULL OR created_by = ''"
        )

        # Check Staff count
        cursor = await db.execute('SELECT COUNT(*) FROM Staff_Users')
        if (await cursor.fetchone())[0] == 0:
            dev_password = os.environ.get("DEV_STAFF_PASSWORD", "Nivasha-Dev-2026!")
            staff_data = [
                ("Admin Commander", "admin@nivasha.org", "MAIN_ADMIN", "active", 0, now),
                ("Dr. Meera Rao", "meera@nivasha.org", "QUESTION_CREATOR", "active", 10, now),
                ("Prof. Arjun Sen", "arjun@nivasha.org", "QUESTION_REVIEWER", "active", 45, now),
                ("Exam Cell Controller", "controller@nivasha.org", "EXAM_CONTROLLER", "active", 0, now),
                ("Chief Security Officer", "security@nivasha.org", "SECURITY_ADMIN", "active", 75, now)
            ]
            for idx, st in enumerate(staff_data):
                # MAIN_ADMIN uses the canonical dev admin password; other staff use dev_password.
                pw = _DEV_ADMIN_PASSWORD if st[2] == 'MAIN_ADMIN' else dev_password
                password_hash, password_salt = auth.hash_password(pw)
                await db.execute('INSERT INTO Staff_Users (staff_id, name, email, role, status, risk_score, last_seen, created_at, password_hash, password_salt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                                 ("STAFF-" + str(uuid.uuid4()).upper(), st[0], st[1], st[2], st[3], st[4], st[5], now, password_hash, password_salt))

            await db.execute('INSERT INTO Reviewer_Assignments (reviewer_id, reviewer_name, question_ids, access_status, last_viewed, risk_score) VALUES (?, ?, ?, ?, ?, ?)',
                             (3, "Prof. Arjun Sen", "[1, 2, 3, 4, 5, 10]", "assigned", now, 45))

        # Upgrade development accounts created by older schemas without credentials.
        cursor = await db.execute('SELECT id FROM Staff_Users WHERE password_hash IS NULL OR password_salt IS NULL')
        for row in await cursor.fetchall():
            password_hash, password_salt = auth.hash_password(os.environ.get("DEV_STAFF_PASSWORD", "Nivasha-Dev-2026!"))
            await db.execute('UPDATE Staff_Users SET password_hash = ?, password_salt = ? WHERE id = ?',
                             (password_hash, password_salt, row[0]))
        role_emails = {
            "MAIN_ADMIN": "admin@nivasha.org", "QUESTION_CREATOR": "meera@nivasha.org",
            "QUESTION_REVIEWER": "arjun@nivasha.org", "EXAM_CONTROLLER": "controller@nivasha.org",
            "SECURITY_ADMIN": "security@nivasha.org",
        }
        for role, email in role_emails.items():
            await db.execute('UPDATE Staff_Users SET email = ? WHERE role = ? AND (email IS NULL OR email = "")', (email, role))
        cursor = await db.execute("SELECT COUNT(*) FROM Staff_Users WHERE role = 'MAIN_ADMIN'")
        if (await cursor.fetchone())[0] == 0:
            password_hash, password_salt = auth.hash_password(_DEV_ADMIN_PASSWORD)
            await db.execute('''INSERT INTO Staff_Users
                (staff_id, name, email, role, status, risk_score, last_seen, created_at, password_hash, password_salt)
                VALUES (?, ?, ?, 'MAIN_ADMIN', 'active', 0, ?, ?, ?, ?)''',
                ("STAFF-" + str(uuid.uuid4()).upper(), "Development Admin", "admin@nivasha.org", now, now, password_hash, password_salt))
                             
            await db.execute('INSERT INTO Risk_Events (staff_user_id, staff_name, role, risk_score, risk_level, trigger_reason, action_taken, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                             (5, "Chief Security Officer", "SECURITY_ADMIN", 75, "HIGH", "Periodic review of forensic vault", "Logged", now))

        # Migration: ensure MAIN_ADMIN password is always the canonical dev admin password.
        # This runs on every startup in development mode so that existing databases get
        # the correct credential even if they were seeded with a different default.
        db.row_factory = aiosqlite.Row
        admin_row = await (await db.execute(
            "SELECT id, password_hash, password_salt FROM Staff_Users WHERE role = 'MAIN_ADMIN' AND status = 'active' ORDER BY id LIMIT 1"
        )).fetchone()
        if admin_row:
            # Only migrate if the stored hash does not match the canonical password
            if not auth.verify_password(_DEV_ADMIN_PASSWORD, admin_row['password_hash'] or '', admin_row['password_salt'] or ''):
                new_hash, new_salt = auth.hash_password(_DEV_ADMIN_PASSWORD)
                await db.execute(
                    'UPDATE Staff_Users SET password_hash = ?, password_salt = ? WHERE id = ?',
                    (new_hash, new_salt, admin_row['id'])
                )

        # Check Submissions
        cursor = await db.execute('SELECT COUNT(*) FROM Submissions')
        if (await cursor.fetchone())[0] == 0:
            sub_receipt = {"student_uuid": "UUID-1788088590-NV2026-002", "submitted_at": now - 120, "total_answered": 10, "score": 85.0, "total": 10, "correct": 9}
            receipt_hash = hashlib.sha256(json.dumps(sub_receipt, sort_keys=True).encode()).hexdigest()
            await db.execute('''INSERT INTO Submissions (student_uuid, exam_id, score, total_marks, percentage, receipt_hash, receipt_json, submitted_at, auto_submitted)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', ("UUID-1788088590-NV2026-002", "EXAM-2026-001", 21.25, 25.0, 85.0, receipt_hash, json.dumps(sub_receipt), now - 120, 0))

        # Audit Logs
        cursor = await db.execute('SELECT COUNT(*) FROM Audit_Logs')
        if (await cursor.fetchone())[0] == 0:
            audit_events = [
                (now - 3600, "system", "SYSTEM", "SERVER_START", "system", "EXAM-2026-001", "Examination Node active in Zero Trust Mode", "INFO"),
                (now - 1000, "student", "UUID-1788088589-NV2026-001", "STUDENT_AUTHENTICATED", "UUID-1788088589-NV2026-001", "EXAM-2026-001", "Candidate verified from Terminal A-101", "INFO"),
                (now - 950, "student", "UUID-1788088589-NV2026-001", "PAPER_GENERATED", "UUID-1788088589-NV2026-001", "EXAM-2026-001", "Unique watermarked form dispatched with ZWSP signature", "INFO"),
                (now - 120, "student", "UUID-1788088590-NV2026-002", "EXAM_SUBMITTED", "UUID-1788088590-NV2026-002", "EXAM-2026-001", "Cryptographic submission receipt generated", "INFO"),
                (now - 60, "staff", "Admin Commander", "FINAL_QUESTIONS_UNLOCKED", None, "EXAM-2026-001", "Exam Controller unlocked final 5-minute question release", "INFO")
            ]
            for ae in audit_events:
                entry = f"{ae[0]}|{ae[3]}|{ae[4] or ''}|{ae[6]}"
                sig = audit.sign_audit_entry(entry)
                await db.execute('''INSERT INTO Audit_Logs (timestamp, actor_type, actor_id, event_type, student_uuid, exam_id, detail, severity, signature)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', (ae[0], ae[1], ae[2], ae[3], ae[4], ae[5], ae[6], ae[7], sig))

        await db.commit()

async def ensure_db_initialized():
    if not os.path.exists(settings.DB_PATH):
        await init_db()
        await seed_demo_data()
    elif settings.IS_DEVELOPMENT:
        # Always keep the development exam window alive on every API call
        # so the exam never permanently expires between backend restarts.
        await _keep_exam_alive()

_exam_alive_refreshed_at: int = 0  # module-level cache to avoid per-request DB writes

async def _keep_exam_alive():
    """Refresh the development exam start/login times to ensure it is always active.

    Called on every API request in development mode (rate-limited to once per 5 minutes).
    Refreshes the exam whenever fewer than 10 minutes remain OR whenever the exam
    has already expired — this catches the case where the server was offline for hours.
    """
    global _exam_alive_refreshed_at
    now = int(time.time())
    # Only update once every 5 minutes to avoid hammering the DB on every request
    if now - _exam_alive_refreshed_at < 300:
        return
    _exam_alive_refreshed_at = now
    try:
        async with aiosqlite.connect(settings.DB_PATH) as db:
            cur = await db.execute(
                "SELECT start_time, duration_seconds FROM Exams WHERE id = 'EXAM-2026-001'"
            )
            row = await cur.fetchone()
            if row:
                end_time = row[0] + row[1]
                # Refresh if < 10 minutes remain OR exam is already expired
                if end_time - now < 600:
                    new_start = now - 120
                    await db.execute(
                        """UPDATE Exams
                           SET start_time = ?, login_open_time = ?, duration_seconds = 7200,
                               status = 'ACTIVE', final_5m_unlocked = 0,
                               final_5m_unlocked_by = NULL, final_5m_unlocked_at = NULL
                           WHERE id = 'EXAM-2026-001'""",
                        (new_start, new_start - 480)
                    )
                    await db.commit()
    except Exception:
        pass  # Non-critical; exam alive check must not break other requests


async def fetch_all_questions() -> list:
    await ensure_db_initialized()
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute('SELECT * FROM Question_Vault')
        rows = await cursor.fetchall()
        
        questions = []
        for r in rows:
            q = dict(r)
            q['text'] = decrypt_field(q.get('question_text_encrypted') or "")
            q['options'] = json.loads(decrypt_field(q.get('options_json_encrypted') or "") or "[]")
            q['correct_answer'] = decrypt_field(q.get('correct_answer_encrypted') or "")
            if q['correct_answer'].startswith('['):
                try: q['correct_answer'] = json.loads(q['correct_answer'])
                except json.JSONDecodeError: pass
            q['explanation'] = decrypt_field(q.get('explanation_encrypted') or "")
            questions.append(q)
        return questions

async def fetch_exam_questions(exam_id: str, include_unreleased_final_5m: bool = True) -> list:
    await ensure_db_initialized()
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        
        # Check if exam has unlocked final 5 minutes
        cursor = await db.execute('SELECT * FROM Exams WHERE id = ?', (exam_id,))
        exam_row = await cursor.fetchone()
        final_unlocked = bool(exam_row['final_5m_unlocked']) if exam_row else False

        query = '''
            SELECT DISTINCT qv.*, eq.is_final_release as exam_q_final_release, eq.sequence_order
            FROM Question_Vault qv
            JOIN Exam_Questions eq ON qv.id = eq.question_id
            WHERE eq.exam_id = ?
        '''
        if not include_unreleased_final_5m and not final_unlocked:
            query += ' AND (eq.is_final_release = 0 OR eq.is_final_release IS NULL)'
            
        query += ' ORDER BY eq.sequence_order ASC, qv.id ASC'
        
        cursor = await db.execute(query, (exam_id,))
        rows = await cursor.fetchall()
        
        questions = []
        for r in rows:
            q = dict(r)
            q['text'] = decrypt_field(q.get('question_text_encrypted') or "")
            q['options'] = json.loads(decrypt_field(q.get('options_json_encrypted') or "") or "[]")
            q['correct_answer'] = decrypt_field(q.get('correct_answer_encrypted') or "")
            if q['correct_answer'].startswith('['):
                try: q['correct_answer'] = json.loads(q['correct_answer'])
                except json.JSONDecodeError: pass
            q['explanation'] = decrypt_field(q.get('explanation_encrypted') or "")
            q['is_final_release'] = bool(q.get('exam_q_final_release', q.get('is_final_release', 0)))
            questions.append(q)
        return questions

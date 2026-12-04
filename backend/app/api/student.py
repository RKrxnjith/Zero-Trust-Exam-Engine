import time
import json
import hashlib
import secrets
import re
from fastapi import APIRouter, HTTPException, Depends, Request, Header, Query
from typing import Dict, Optional, Any
import aiosqlite

from app.db.database import encrypt_field, decrypt_field, fetch_exam_questions
from app.core.config import settings
from app.schemas.base import AuthRequest, FetchPaperRequest, HeartbeatRequest, SecurityEventRequest, SubmitRequest
from app.db import database
from app.exam.generator import FairExamFormGenerator
from app.forensic import watermark
from app.services import telemetry, audit, behavioral
from app.api.ws import manager
from app.security import rsa as rsa_security

router = APIRouter()

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

async def get_student_session(
    authorization: Optional[str] = Header(None),
    student_uuid: Optional[str] = Query(None),
):
    """Resolve student identity from an opaque bearer token.

    The UUID query compatibility path exists only in explicit development mode.
    """
    await database.ensure_db_initialized()
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        now = int(time.time())
        async with aiosqlite.connect(settings.DB_PATH) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                '''SELECT ss.*, s.status AS student_status
                   FROM Student_Sessions ss JOIN Students s ON s.uuid = ss.student_uuid
                   WHERE ss.token_hash = ?''', (_token_hash(token),)
            )
            session = await cursor.fetchone()
            if not session or session['status'] != 'ACTIVE' or session['expires_at'] <= now:
                raise HTTPException(status_code=401, detail="Student session expired or invalid")
            if session['student_status'] in {'DISABLED', 'LOCKED'}:
                raise HTTPException(status_code=403, detail="Student session is disabled or locked")
            await db.execute('UPDATE Student_Sessions SET last_seen_at = ? WHERE id = ?', (now, session['id']))
            await db.commit()
            return dict(session)
    if settings.IS_DEVELOPMENT and student_uuid:
        async with aiosqlite.connect(settings.DB_PATH) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute('SELECT * FROM Students WHERE uuid = ?', (student_uuid,))
            student = await cursor.fetchone()
        if student:
            return {"id": f"dev-{student_uuid}", "student_uuid": student_uuid,
                    "exam_id": student['assigned_exam_id'], "status": "ACTIVE"}
    raise HTTPException(status_code=401, detail="A valid student bearer session is required")

async def _authorize_body_identity(authorization: Optional[str], claimed_uuid: str) -> dict:
    if not authorization and settings.IS_DEVELOPMENT:
        return {"student_uuid": claimed_uuid, "id": f"dev-{claimed_uuid}"}
    session = await get_student_session(authorization=authorization)
    if session['student_uuid'] != claimed_uuid:
        raise HTTPException(status_code=403, detail="Student identity does not match authenticated session")
    return session

@router.post("/authenticate")
async def student_auth(request: AuthRequest):
    identifier = request.get_identifier()
    if not identifier:
        raise HTTPException(status_code=400, detail="Identifier (Student UUID or Roll Number) is required")
    uuid_format = re.compile(r"^UUID-[A-Za-z0-9]+-[A-Za-z0-9-]+$")
    if not settings.IS_DEVELOPMENT and not uuid_format.fullmatch(identifier):
        raise HTTPException(status_code=400, detail="Invalid Student UUID format")

    await database.ensure_db_initialized()

    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute('SELECT * FROM Students WHERE uuid = ? OR roll_no = ?', (identifier, identifier))
        student = await cursor.fetchone()
        
    if not student:
        raise HTTPException(status_code=401, detail="Invalid student UUID or roll number. Student record not found.")
        
    if student['status'] == 'DISABLED':
        raise HTTPException(status_code=403, detail="Student account has been disabled by examination administrator.")
    if student['status'] == 'SUBMITTED':
        raise HTTPException(status_code=409, detail="Exam already submitted")

    exam_id = student['assigned_exam_id']
    if not exam_id:
        raise HTTPException(status_code=409, detail="No exam assigned to this student")
    
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute('SELECT * FROM Exams WHERE id = ?', (exam_id,))
        exam = await cursor.fetchone()

    now = int(time.time())
    
    if exam:
        start_time = exam['start_time'] or (now - 60)
        login_open_time = exam['login_open_time'] or (start_time - 600)
        duration_seconds = exam['duration_seconds'] or 3600
        exam_title = exam['title']
        final_unlocked = bool(exam['final_5m_unlocked'])
    else:
        raise HTTPException(status_code=409, detail="Assigned exam is unavailable")
    if str(exam['status']).upper() not in {'ACTIVE', 'READY', 'SCHEDULED'}:
        raise HTTPException(status_code=409, detail="Assigned exam is not available")
    exam_end_time = start_time + duration_seconds
    if now >= exam_end_time:
        raise HTTPException(status_code=410, detail="Exam expired")

    # Check pre-exam login window
    if now < login_open_time:
        wait_seconds = login_open_time - now
        return {
            "ok": False,
            "status": "LOGIN_NOT_OPEN",
            "message": f"Examination login window opens in {wait_seconds} seconds.",
            "login_open_time": login_open_time,
            "exam_start_time": start_time,
            "server_time": now,
            "wait_seconds": wait_seconds
        }

    is_exam_started = now >= start_time
    time_until_start = max(0, start_time - now)

    # Log successful authentication
    async with aiosqlite.connect(settings.DB_PATH) as db:
        entry = f"{now}|{student['uuid']}|STUDENT_AUTHENTICATED|INFO|Terminal: {student['seat_number'] or 'A-101'}"
        sig = audit.sign_audit_entry(entry)
        await db.execute('''INSERT INTO Audit_Logs (timestamp, actor_type, actor_id, event_type, student_uuid, exam_id, detail, severity, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', 
            (now, "student", student['uuid'], "STUDENT_AUTHENTICATED", student['uuid'], exam_id, f"Terminal: {student['seat_number'] or 'A-101'}", "INFO", sig))
        await db.commit()

    session_token = secrets.token_urlsafe(48)
    session_id = "SES-" + secrets.token_hex(16)
    expires_at = max(start_time + duration_seconds + 900, now + 900)
    async with aiosqlite.connect(settings.DB_PATH) as db:
        existing_session = await (await db.execute('''SELECT id FROM Student_Sessions
            WHERE student_uuid = ? AND exam_id = ? AND status = 'ACTIVE' AND expires_at > ? LIMIT 1''',
            (student['uuid'], exam_id, now))).fetchone()
        if existing_session and not settings.IS_DEVELOPMENT:
            raise HTTPException(status_code=409, detail="An active exam session already exists for this student")
        if existing_session:
            await db.execute("UPDATE Student_Sessions SET status = 'REVOKED' WHERE student_uuid = ? AND exam_id = ? AND status = 'ACTIVE'",
                             (student['uuid'], exam_id))
        await db.execute(
            '''INSERT INTO Student_Sessions
               (id, token_hash, student_uuid, exam_id, status, created_at, expires_at, last_seen_at)
               VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?)''',
            (session_id, _token_hash(session_token), student['uuid'], exam_id, now, expires_at, now)
        )
        await db.commit()

    return {
        "ok": True,
        "authenticated": True,
        "status": "authenticated",
        "student_uuid": student['uuid'],
        "uuid": student['uuid'],
        "name": student['name'],
        "roll_no": student['roll_no'],
        "seat": student['seat_number'] or "A-101",
        "center": "Zero Trust Examination Center",
        "exam_id": exam_id,
        "exam_title": exam_title,
        "duration_seconds": duration_seconds,
        "server_time": now,
        "exam_start_time": start_time,
        "exam_end_time": exam_end_time,
        "login_open_time": login_open_time,
        "is_exam_started": is_exam_started,
        "time_until_start": time_until_start,
        "final_5m_unlocked": final_unlocked,
        "login_window_open": True,
        "token": session_token,
        "session_id": session_id,
        "session": {"id": session_id, "exam_id": exam_id, "status": "READY" if is_exam_started else "VERIFIED"},
        "student": {
            "uuid": student['uuid'], 
            "name": student['name'],
            "roll_no": student['roll_no'],
            "seat": student['seat_number'] or "A-101"
        }
    }

async def _get_or_generate_paper(student_uuid: str, exam_id: Optional[str] = None):
    await database.ensure_db_initialized()

    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        
        # Check student assigned exam if not provided
        cursor = await db.execute('SELECT * FROM Students WHERE uuid = ?', (student_uuid,))
        student = await cursor.fetchone()
        if student and not exam_id:
            exam_id = student['assigned_exam_id'] or "EXAM-2026-001"
        elif not exam_id:
            exam_id = "EXAM-2026-001"

        cursor = await db.execute('SELECT * FROM Exams WHERE id = ?', (exam_id,))
        exam = await cursor.fetchone()
        exam_duration = exam['duration_seconds'] if exam else 3600
        exam_total_marks = exam['total_marks'] if exam else 0
        exam_title = exam['title'] if exam else "Zero Trust Assessment"
        final_unlocked = bool(exam['final_5m_unlocked']) if exam else False

        cursor = await db.execute('SELECT * FROM Generated_Papers WHERE student_uuid = ? AND exam_id = ?', (student_uuid, exam_id))
        existing_paper = await cursor.fetchone()
        
    if existing_paper:
        paper_data = json.loads(existing_paper['paper_json'])
        existing_questions = paper_data if isinstance(paper_data, list) else paper_data.get("questions", [])
        existing_ids = [question.get("id") for question in existing_questions if question.get("id") is not None]
        existing_content = [FairExamFormGenerator.question_identity(question) for question in existing_questions]
        nonempty_content = [identity for identity in existing_content if identity]
        if (len(existing_ids) != len(set(existing_ids)) or
                len(nonempty_content) != len(set(nonempty_content))):
            # Regenerate malformed legacy papers before they are shown. A
            # submitted paper is never regenerated because authentication has
            # already rejected that student before reaching this point.
            async with aiosqlite.connect(settings.DB_PATH) as db:
                await db.execute('DELETE FROM Generated_Papers WHERE id = ?', (existing_paper['id'],))
                await db.commit()
            existing_paper = None

    if existing_paper:
        paper_data = json.loads(existing_paper['paper_json'])
        if isinstance(paper_data, list):
            paper_data = {
                "title": exam_title,
                "exam_id": exam_id,
                "questions": paper_data,
                "total_questions": len(paper_data),
                "duration_seconds": exam_duration,
                "final_5m_unlocked": final_unlocked
            }
        else:
            paper_data["final_5m_unlocked"] = final_unlocked
            paper_data["title"] = exam_title
            paper_data["exam_id"] = exam_id
        paper_data["total_marks"] = exam_total_marks
        return paper_data
        
    all_exam_q = await fetch_exam_questions(exam_id, include_unreleased_final_5m=True)
    allowed_types = json.loads(exam['allowed_question_types_json'] or '[]') if exam else []
    if allowed_types:
        allowed = {str(value).lower() for value in allowed_types}
        all_exam_q = [q for q in all_exam_q if str(q.get('question_type', q.get('type', ''))).lower() in allowed]
    rules = json.loads(exam['selection_rules_json'] or '{}') if exam else {}
    if rules.get('subjects'):
        subjects = {str(value).lower() for value in rules['subjects']}
        all_exam_q = [q for q in all_exam_q if str(q.get('subject', '')).lower() in subjects]
    if rules.get('topics'):
        topics = {str(value).lower() for value in rules['topics']}
        all_exam_q = [q for q in all_exam_q if str(q.get('topic', '')).lower() in topics]
    if rules.get('min_difficulty') is not None:
        all_exam_q = [q for q in all_exam_q if float(q.get('irt_difficulty', 0)) >= float(rules['min_difficulty'])]
    if rules.get('max_difficulty') is not None:
        all_exam_q = [q for q in all_exam_q if float(q.get('irt_difficulty', 1)) <= float(rules['max_difficulty'])]
    if not all_exam_q:
        raise HTTPException(status_code=409, detail="Question paper unavailable: no approved questions are assigned to this exam")
    target_count = exam['total_questions'] if exam and exam['total_questions'] else len(all_exam_q)
    selected_qs = FairExamFormGenerator.generate_deterministic_paper(all_exam_q, student_uuid, target_count=target_count)
    
    watermarked_paper = []
    honeytoken_answers = {}
    now = int(time.time())
    
    for q in selected_qs:
        wq = watermark.embed_watermark(q, student_uuid)
        honeytoken_answers[str(wq['id'])] = wq.get('correct_answer')
        
        # Log watermark mapping
        wm_id = "WM-" + secrets.token_hex(16).upper()
        async with aiosqlite.connect(settings.DB_PATH) as db:
            await db.execute('''INSERT INTO Watermark_Mapping 
                (exam_id, student_uuid, question_id, watermark_id, generation_timestamp)
                VALUES (?, ?, ?, ?, ?)''', (exam_id, student_uuid, wq['id'], wm_id, now))
            await db.commit()
            
        # Ensure question field structure aligns with kiosk UI expectations
        if "type" not in wq and "question_type" in wq:
            wq["type"] = wq["question_type"].lower()
            
        wq.pop('correct_answer', None)
        wq.pop('correct_answer_encrypted', None)
        watermarked_paper.append(wq)
        
    paper_structure = {
        "title": exam_title,
        "exam_id": exam_id,
        "questions": watermarked_paper,
        "total_questions": len(watermarked_paper),
        "duration_seconds": exam_duration,
        "total_marks": exam_total_marks,
        "final_5m_unlocked": final_unlocked
    }

    async with aiosqlite.connect(settings.DB_PATH) as db:
        await db.execute('''INSERT INTO Generated_Papers (student_uuid, exam_id, paper_json, honeytoken_answers_json, created_at)
            VALUES (?, ?, ?, ?, ?)''', (student_uuid, exam_id, json.dumps(paper_structure), encrypt_field(json.dumps(honeytoken_answers)), now))
        
        entry = f"{now}|PAPER_GENERATED|{student_uuid}|Unique watermarked paper generated"
        sig = audit.sign_audit_entry(entry)
        await db.execute('''INSERT INTO Audit_Logs (timestamp, actor_type, actor_id, event_type, student_uuid, exam_id, detail, severity, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', 
            (now, "student", student_uuid, "PAPER_GENERATED", student_uuid, exam_id, f"Generated {len(watermarked_paper)} item paper", "INFO", sig))
        await db.commit()
        
    return paper_structure

def _released_paper_view(paper_structure: dict) -> dict:
    """Return a student-safe release view without changing the persisted form."""
    view = dict(paper_structure)
    questions = list(paper_structure.get("questions", []))
    if not paper_structure.get("final_5m_unlocked", False):
        questions = [q for q in questions if not bool(q.get("is_final_release"))]
    view["questions"] = questions
    view["released_questions"] = len(questions)
    view["configured_total_questions"] = paper_structure.get("total_questions", len(questions))
    return view

@router.get("/fetch-paper")
async def fetch_paper_get(session: dict = Depends(get_student_session)):
    now = int(time.time())
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        exam = await (await db.execute('SELECT * FROM Exams WHERE id = ?', (session['exam_id'],))).fetchone()
    if not exam:
        raise HTTPException(status_code=409, detail="Assigned exam is unavailable")
    if now < exam['start_time']:
        raise HTTPException(status_code=425, detail=f"Exam not yet open; starts in {exam['start_time'] - now} seconds")
    if now >= exam['start_time'] + exam['duration_seconds']:
        raise HTTPException(status_code=410, detail="Exam expired")
    paper_structure = await _get_or_generate_paper(session['student_uuid'], session['exam_id'])
    paper_structure = _released_paper_view(paper_structure)
    return {
        "ok": True,
        "paper": paper_structure,
        "duration_seconds": paper_structure.get("duration_seconds", 3600),
        "total_questions": paper_structure.get("total_questions", len(paper_structure["questions"])),
        "total_marks": paper_structure.get("total_marks", 0),
        "final_5m_unlocked": paper_structure.get("final_5m_unlocked", False),
        "questions": paper_structure["questions"]
    }

@router.post("/fetch-paper")
async def fetch_paper_post(request: FetchPaperRequest, authorization: Optional[str] = Header(None)):
    student_uuid = request.student_uuid or request.uuid
    if not student_uuid:
        raise HTTPException(status_code=400, detail="student_uuid is required")
    await _authorize_body_identity(authorization, student_uuid)

    await database.ensure_db_initialized()
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute('SELECT * FROM Students WHERE uuid = ?', (student_uuid,))
        student = await cursor.fetchone()
    if not student:
        raise HTTPException(status_code=401, detail="Student session unauthenticated")

    paper_structure = await _get_or_generate_paper(student_uuid, student['assigned_exam_id'])
    paper_structure = _released_paper_view(paper_structure)
    return {
        "ok": True,
        "paper": paper_structure,
        "duration_seconds": paper_structure.get("duration_seconds", 3600),
        "total_questions": paper_structure.get("total_questions", len(paper_structure["questions"])),
        "total_marks": paper_structure.get("total_marks", 0),
        "final_5m_unlocked": paper_structure.get("final_5m_unlocked", False),
        "questions": paper_structure["questions"]
    }

@router.get("/exam")
async def get_student_exam(session: dict = Depends(get_student_session)):
    return await fetch_paper_get(session)

@router.post("/heartbeat")
async def student_heartbeat(request: HeartbeatRequest, authorization: Optional[str] = Header(None)):
    session = await _authorize_body_identity(authorization, request.student_uuid)
    if not settings.IS_DEVELOPMENT and request.session_id != session['id']:
        raise HTTPException(status_code=403, detail="Session identity does not match authenticated token")
    now = int(time.time())
    await database.ensure_db_initialized()

    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute('SELECT * FROM Students WHERE uuid = ?', (request.student_uuid,))
        student = await cursor.fetchone()
        
        exam_id = student['assigned_exam_id'] if student else (request.exam_id or "EXAM-2026-001")
        cursor = await db.execute('SELECT * FROM Exams WHERE id = ?', (exam_id,))
        exam = await cursor.fetchone()
        final_unlocked = bool(exam['final_5m_unlocked']) if exam else False

        # Calculate authoritative remaining seconds
        if exam and exam['start_time']:
            end_time = exam['start_time'] + exam['duration_seconds']
            auth_remaining = max(0, end_time - now)
        else:
            auth_remaining = request.remaining_seconds or 3600

        await db.execute('UPDATE Students SET updated_at = ?, status = ? WHERE uuid = ?', 
                         (now, request.status or "ACTIVE", request.student_uuid))
        
        state_digest = {
            "responses": request.responses,
            "remaining_seconds": auth_remaining,
            "flags": request.flags,
            "status": request.status
        }
        try:
            await db.execute('UPDATE Students SET cached_state_json = ? WHERE uuid = ?', (encrypt_field(json.dumps(state_digest)), request.student_uuid))
        except Exception:
            pass
        await db.execute('''INSERT INTO Responses
            (session_id, student_uuid, exam_id, responses_encrypted, flags_encrypted, current_question, saved_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET responses_encrypted=excluded.responses_encrypted,
            flags_encrypted=excluded.flags_encrypted, current_question=excluded.current_question, saved_at=excluded.saved_at''',
            (session['id'], request.student_uuid, exam_id, encrypt_field(json.dumps(request.responses or {})),
             encrypt_field(json.dumps(request.flags or {})), request.current_question or 0, now))
        await db.commit()
        
    await manager.broadcast({
        "type": "heartbeat", "student_uuid": request.student_uuid, "timestamp": now, "status": request.status, "remaining": auth_remaining
    })
    response_payload = {
        "ok": True, 
        "status": "recorded", 
        "server_time": now,
        "remaining_seconds": auth_remaining,
        "final_5m_unlocked": final_unlocked
    }
    if auth_remaining == 0:
        submission = await submit_exam(SubmitRequest(
            student_uuid=request.student_uuid, exam_id=exam_id, responses=request.responses or {}, auto_submit=True), authorization)
        response_payload["auto_submitted"] = True
        response_payload["receipt_hash"] = submission.get("receipt_hash")
    return response_payload

@router.post("/autosave")
async def student_autosave(request: HeartbeatRequest, authorization: Optional[str] = Header(None)):
    return await student_heartbeat(request, authorization)

@router.post("/log-security-event")
async def log_security_event(request: SecurityEventRequest, authorization: Optional[str] = Header(None)):
    session = await _authorize_body_identity(authorization, request.student_uuid)
    if not settings.IS_DEVELOPMENT and request.session_id != session['id']:
        raise HTTPException(status_code=403, detail="Session identity does not match authenticated token")
    event_type = request.get_event_type()
    detail = request.get_detail()
    normalized_type = next((name for name in (
        "clipboard_attempt", "shortcut_attempt", "focus_loss", "window_blur", "print_attempt",
        "devtools_attempt", "devtools_opened", "screen_capture_attempt") if event_type.lower().startswith(name)), event_type.lower())
    severity = telemetry.evaluate_incident_severity(normalized_type, detail)
    now = int(time.time())
    
    await database.ensure_db_initialized()
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        policy = await (await db.execute('SELECT risk_weight, severity FROM Security_Policy WHERE event_type = ?', (normalized_type,))).fetchone()
        risk_weight = policy['risk_weight'] if policy else 0
        severity = policy['severity'] if policy else severity
        await db.execute('''INSERT INTO Telemetry_Events (student_uuid, session_id, event_type, severity, detail, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)''', (request.student_uuid, request.session_id, event_type, severity, detail, now))
            
        audit_event = normalized_type.upper()
        entry = f"{now}|{request.student_uuid}|{audit_event}|{severity}|{detail}"
        sig = audit.sign_audit_entry(entry)
        await db.execute('''INSERT INTO Audit_Logs (timestamp, actor_type, actor_id, event_type, student_uuid, exam_id, detail, severity, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (now, "student", request.student_uuid, audit_event, request.student_uuid, session.get('exam_id'), detail, severity, sig))
        cutoff = now - 3600
        recent = await (await db.execute('SELECT event_type FROM Telemetry_Events WHERE student_uuid = ? AND timestamp >= ?',
                                         (request.student_uuid, cutoff))).fetchall()
        policy_rows = await (await db.execute('SELECT event_type, risk_weight FROM Security_Policy')).fetchall()
        weights = {row['event_type']: row['risk_weight'] for row in policy_rows}
        risk_score = 0
        event_counts = {}
        for row in recent:
            matched = next((key for key in weights if row['event_type'].lower().startswith(key)), None)
            risk_score += weights.get(matched, 0)
            if matched:
                event_counts[matched] = event_counts.get(matched, 0) + 1
        risk_score = min(risk_score, 100)
        anomaly_score = behavioral.model.anomaly_score(event_counts)
        await db.execute('''UPDATE Telemetry_Events SET risk_score = ?, anomaly_score = ?
            WHERE id = (SELECT id FROM Telemetry_Events WHERE student_uuid = ? ORDER BY id DESC LIMIT 1)''',
            (risk_score, anomaly_score, request.student_uuid))
        if risk_score >= settings.RISK_ALERT_THRESHOLD:
            alert_detail = f"Risk score {risk_score} reached configured threshold {settings.RISK_ALERT_THRESHOLD}"
            sig = audit.sign_audit_entry(f"{now}|{request.student_uuid}|RISK_THRESHOLD_REACHED|HIGH|{alert_detail}")
            await db.execute('''INSERT INTO Audit_Logs (timestamp, actor_type, actor_id, event_type, student_uuid, detail, severity, signature)
                VALUES (?, 'system', 'RISK_ENGINE', 'RISK_THRESHOLD_REACHED', ?, ?, 'HIGH', ?)''',
                (now, request.student_uuid, alert_detail, sig))
            if settings.RISK_AUTO_LOCK:
                await db.execute("UPDATE Students SET status = 'LOCKED', updated_at = ? WHERE uuid = ?", (now, request.student_uuid))
                await db.execute("UPDATE Student_Sessions SET status = 'LOCKED' WHERE student_uuid = ?", (request.student_uuid,))
        await db.commit()
        
    await manager.broadcast({
        "type": "security_event", "student_uuid": request.student_uuid, 
        "event_type": event_type, "severity": severity, "timestamp": now
    })
    return {"ok": True, "status": "logged", "severity": severity, "risk_weight": risk_weight,
            "risk_score": risk_score, "behavioral_anomaly_score": anomaly_score}

@router.post("/submit")
async def submit_exam(request: SubmitRequest, authorization: Optional[str] = Header(None)):
    session = await _authorize_body_identity(authorization, request.student_uuid)
    answers = request.get_answers()
    await database.ensure_db_initialized()

    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row

        # Check existing submission
        student_row = await (await db.execute('SELECT assigned_exam_id FROM Students WHERE uuid = ?', (request.student_uuid,))).fetchone()
        authorized_exam_id = session.get('exam_id') or (student_row['assigned_exam_id'] if student_row else request.exam_id)
        if request.exam_id and request.exam_id != authorized_exam_id:
            raise HTTPException(status_code=403, detail="Exam identity does not match authenticated session")
        cursor = await db.execute('SELECT * FROM Submissions WHERE student_uuid = ? AND exam_id = ?',
                                  (request.student_uuid, authorized_exam_id))
        existing_sub = await cursor.fetchone()
        if existing_sub:
            sub_dict = dict(existing_sub)
            receipt = json.loads(sub_dict.get('receipt_json') or '{}')
            total_marks = sub_dict.get('total_marks', 25.0)
            percentage = sub_dict.get('percentage', 0)
            return {
                "ok": True,
                "status": "submitted",
                "student_uuid": request.student_uuid,
                "score": sub_dict['score'],
                "total_marks": total_marks,
                "percentage": percentage,
                "correct": receipt.get('correct', 0),
                "wrong": receipt.get('wrong', sub_dict.get('wrong_count', 0)),
                "unanswered": receipt.get('unanswered', sub_dict.get('unanswered_count', 0)),
                "result": sub_dict.get('result') or receipt.get('result') or ("PASS" if percentage >= 40 else "FAIL"),
                "total": receipt.get('total', 0),
                "receipt_hash": sub_dict['receipt_hash'],
                "receipt_signature": sub_dict.get('receipt_signature'),
                "submitted_at": sub_dict['submitted_at'],
                "message": "Exam already submitted"
            }

        cursor = await db.execute('SELECT * FROM Generated_Papers WHERE student_uuid = ? AND exam_id = ?',
                                  (request.student_uuid, authorized_exam_id))
        paper_record = await cursor.fetchone()

        cursor = await db.execute('SELECT * FROM Students WHERE uuid = ?', (request.student_uuid,))
        student_record = await cursor.fetchone()

    if not paper_record:
        raise HTTPException(status_code=400, detail="No generated paper found for this student")

    encoded_answers = paper_record['honeytoken_answers_json'] or "{}"
    decrypted_answers = decrypt_field(encoded_answers)
    # Backward-compatible migration path for papers generated before answer encryption.
    honeytoken_answers = json.loads(decrypted_answers or encoded_answers)
    exam_id = paper_record['exam_id'] or (student_record['assigned_exam_id'] if student_record else "EXAM-2026-001")

    # Capture the latest saved palette/review state with the immutable
    # submission.  Answers themselves always come from this submit request.
    review_flags = {}
    async with aiosqlite.connect(settings.DB_PATH) as db:
        latest_state = await (await db.execute(
            '''SELECT flags_encrypted FROM Responses
               WHERE session_id = ? AND student_uuid = ? AND exam_id = ?''',
            (session.get('id'), request.student_uuid, exam_id)
        )).fetchone()
    if latest_state and latest_state[0]:
        try:
            review_flags = json.loads(decrypt_field(latest_state[0]) or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            review_flags = {}

    total = len(honeytoken_answers)
    correct = 0
    earned_marks = 0
    total_possible_marks = 0

    # Fetch marks per question from Vault
    vault_q_map = {}
    vault_qs = await database.fetch_all_questions()
    for vq in vault_qs:
        vault_q_map[str(vq['id'])] = vq

    for q_id, true_ans in honeytoken_answers.items():
        q_marks = vault_q_map.get(str(q_id), {}).get('marks', 2)
        total_possible_marks += q_marks
        user_ans = answers.get(str(q_id))
        
        # Compare answers
        if user_ans is not None:
            if str(user_ans).strip().lower() == str(true_ans).strip().lower():
                correct += 1
                earned_marks += q_marks
            elif isinstance(user_ans, list) and isinstance(true_ans, list):
                if sorted([str(x).strip() for x in user_ans]) == sorted([str(x).strip() for x in true_ans]):
                    correct += 1
                    earned_marks += q_marks

    percentage = round((earned_marks / total_possible_marks * 100), 2) if total_possible_marks > 0 else 0
    now = int(time.time())
    answered_count = sum(1 for value in answers.values() if value not in (None, "", []))
    unanswered_count = max(0, total - answered_count)
    wrong_count = max(0, answered_count - correct)
    result = "PASS" if percentage >= 40 else "FAIL"

    receipt = {
        "student_uuid": request.student_uuid,
        "exam_id": exam_id,
        "submitted_at": now,
        "total_answered": len(answers),
        "score": earned_marks,
        "total_marks": total_possible_marks,
        "percentage": percentage,
        "correct": correct,
        "wrong": wrong_count,
        "unanswered": unanswered_count,
        "result": result,
        "total": total,
        "auto_submitted": bool(request.auto_submit)
    }
    receipt_hash = hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()
    receipt_signature = rsa_security.sign(receipt_hash.encode("ascii"))

    async with aiosqlite.connect(settings.DB_PATH) as db:
        await db.execute('''INSERT INTO Submissions
            (student_uuid, exam_id, score, total_marks, percentage, receipt_hash, receipt_json, submitted_at,
             auto_submitted, responses_encrypted, correct_count, wrong_count, unanswered_count, result, receipt_signature,
             review_flags_encrypted)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (request.student_uuid, exam_id, earned_marks, total_possible_marks, percentage, receipt_hash,
             json.dumps(receipt), now, int(bool(request.auto_submit)), encrypt_field(json.dumps(answers)),
             correct, wrong_count, unanswered_count, result, receipt_signature, encrypt_field(json.dumps(review_flags))))

        await db.execute('UPDATE Students SET status = ?, updated_at = ? WHERE uuid = ?', ("SUBMITTED", now, request.student_uuid))

        event_name = "EXAM_AUTO_SUBMITTED" if request.auto_submit else "EXAM_SUBMITTED"
        entry = f"{now}|{event_name}|{request.student_uuid}|Score: {earned_marks}/{total_possible_marks} ({percentage}%)|Hash: {receipt_hash}"
        sig = audit.sign_audit_entry(entry)
        await db.execute('''INSERT INTO Audit_Logs (timestamp, actor_type, actor_id, event_type, student_uuid, exam_id, detail, severity, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', 
            (now, "student", request.student_uuid, event_name, request.student_uuid, exam_id, f"Score: {earned_marks}/{total_possible_marks} | Hash: {receipt_hash}", "INFO", sig))
        await db.commit()

    await manager.broadcast({"type": "exam_submit", "student_uuid": request.student_uuid, "timestamp": now, "score": percentage})

    return {
        "ok": True,
        "status": "submitted",
        "student_uuid": request.student_uuid,
        "score": earned_marks,
        "total_marks": total_possible_marks,
        "percentage": percentage,
        "correct": correct,
        "wrong": wrong_count,
        "unanswered": unanswered_count,
        "result": result,
        "total": total,
        "receipt_hash": receipt_hash,
        "receipt_signature": receipt_signature,
        "submitted_at": now
    }

@router.get("/receipt/{receipt_hash}/verify")
async def verify_receipt(receipt_hash: str):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        row = await (await db.execute('SELECT receipt_signature FROM Submissions WHERE receipt_hash = ? ORDER BY id DESC LIMIT 1',
                                      (receipt_hash,))).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Receipt not found")
    return {"receipt_hash": receipt_hash,
            "valid": bool(row['receipt_signature']) and rsa_security.verify(receipt_hash.encode("ascii"), row['receipt_signature'])}

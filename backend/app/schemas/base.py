from pydantic import BaseModel, Field
from typing import Dict, List, Optional, Any

# --- Admin Schemas ---
class SyncPayloadRequest(BaseModel):
    envelope_hex: str
    
class TraceLeakRequest(BaseModel):
    leaked_text: Optional[str] = None
    leak_text: Optional[str] = None
    candidate_uuids: Optional[List[str]] = None

    def get_leaked_text(self) -> str:
        return self.leaked_text if self.leaked_text is not None else (self.leak_text or "")

class StudentRegisterRequest(BaseModel):
    name: str
    roll_no: Optional[str] = None
    roll: Optional[str] = None
    email: Optional[str] = None
    seat: Optional[str] = None
    seat_number: Optional[str] = None
    assigned_exam_id: Optional[str] = None
    exam_id: Optional[str] = None
    status: Optional[str] = "REGISTERED"

    def get_roll_no(self) -> str:
        return self.roll_no or self.roll or ""

    def get_seat(self) -> str:
        return self.seat_number or self.seat or "A-101"

    def get_exam_id(self) -> str:
        return self.assigned_exam_id or self.exam_id or "EXAM-2026-001"

class StudentUpdateRequest(BaseModel):
    name: Optional[str] = None
    roll_no: Optional[str] = None
    email: Optional[str] = None
    seat_number: Optional[str] = None
    assigned_exam_id: Optional[str] = None
    status: Optional[str] = None

class ExamCreateRequest(BaseModel):
    id: Optional[str] = None
    title: str
    start_time: Optional[int] = None
    login_open_time: Optional[int] = None
    duration_seconds: Optional[int] = 3600
    total_questions: Optional[int] = 10
    total_marks: Optional[int] = 25
    unlock_policy: Optional[str] = "controller_required"
    question_ids: Optional[List[int]] = []
    allowed_question_types: Optional[List[str]] = None
    selection_rules: Optional[Dict[str, Any]] = None

class ExamUpdateRequest(BaseModel):
    title: Optional[str] = None
    start_time: Optional[int] = None
    login_open_time: Optional[int] = None
    duration_seconds: Optional[int] = None
    total_questions: Optional[int] = None
    total_marks: Optional[int] = None
    unlock_policy: Optional[str] = None
    status: Optional[str] = None
    allowed_question_types: Optional[List[str]] = None
    selection_rules: Optional[Dict[str, Any]] = None

class ExamUnlockRequest(BaseModel):
    exam_id: str
    comments: Optional[str] = None

# --- Student Schemas ---
class AuthRequest(BaseModel):
    identifier: Optional[str] = None
    roll_number: Optional[str] = None
    roll_no: Optional[str] = None
    uuid: Optional[str] = None
    student_uuid: Optional[str] = None

    def get_identifier(self) -> str:
        return self.identifier or self.student_uuid or self.uuid or self.roll_number or self.roll_no or ""
    
class FetchPaperRequest(BaseModel):
    student_uuid: Optional[str] = None
    uuid: Optional[str] = None

class HeartbeatRequest(BaseModel):
    student_uuid: str
    session_id: Optional[str] = "default-session"
    exam_id: Optional[str] = "EXAM-2026-001"
    active_question_id: Optional[Any] = 0
    current_question: Optional[int] = 0
    responses: Optional[dict] = {}
    time_remaining: Optional[int] = None
    remaining_seconds: Optional[int] = 3600
    visited: Optional[List[Any]] = []
    marked_for_review: Optional[List[Any]] = []
    flags: Optional[dict] = {}
    security_events: Optional[List[dict]] = []
    autosave_digest: Optional[str] = None
    status: Optional[str] = "active"
    
class SecurityEventRequest(BaseModel):
    student_uuid: str
    session_id: Optional[str] = "default-session"
    event_type: Optional[str] = None
    type: Optional[str] = None
    detail: Optional[str] = None
    timestamp: Optional[Any] = None
    question_idx: Optional[int] = 0

    def get_event_type(self) -> str:
        return self.event_type or self.type or "unknown_event"

    def get_detail(self) -> str:
        return self.detail or f"Event {self.get_event_type()} at question {self.question_idx}"
    
class SubmitRequest(BaseModel):
    student_uuid: str
    exam_id: Optional[str] = None
    answers: Optional[Dict[str, Any]] = None
    responses: Optional[Dict[str, Any]] = None
    remaining_seconds: Optional[int] = 0
    auto_submit: Optional[bool] = False

    def get_answers(self) -> Dict[str, Any]:
        return self.answers if self.answers is not None else (self.responses or {})

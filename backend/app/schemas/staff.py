from pydantic import BaseModel
from typing import List, Optional, Any

class PolicyStatus(BaseModel):
    role_based_access_control: bool = True
    assignment_based_reviewer_access: bool = True
    staff_question_views_logged: bool = True
    risk_scoring_active: bool = True
    raw_paper_exposure_minimized: bool = True
    forensic_lead_wording_enforced: bool = True

class StaffUserResponse(BaseModel):
    id: int
    staff_id: str
    name: str
    role: str
    status: str
    risk_score: int
    last_seen: int

class StaffCreateRequest(BaseModel):
    name: str
    role: str
    email: Optional[str] = None
    phone: Optional[str] = None
    status: Optional[str] = "active"
    password: Optional[str] = None

class StaffLoginRequest(BaseModel):
    staff_id: Optional[str] = None
    email: Optional[str] = None
    password: Optional[str] = None

class StaffUpdateRequest(BaseModel):
    name: Optional[str] = None
    role: Optional[str] = None
    email: Optional[str] = None
    status: Optional[str] = None
    password: Optional[str] = None

class StaffSelfUpdateRequest(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    current_password: Optional[str] = None
    new_password: Optional[str] = None

class QuestionCreateRequest(BaseModel):
    subject: str = "General"
    topic: str = "General"
    irt_difficulty: float = 0.5
    question_type: str = "MCQ"
    marks: int = 2
    estimated_time_seconds: int = 90
    question_text: str
    options: List[Any] = []
    correct_answer: Any
    explanation: Optional[str] = ""
    status: Optional[str] = "APPROVED"
    is_final_release: Optional[bool] = False

class QuestionUpdateRequest(BaseModel):
    subject: Optional[str] = None
    topic: Optional[str] = None
    irt_difficulty: Optional[float] = None
    question_type: Optional[str] = None
    marks: Optional[int] = None
    estimated_time_seconds: Optional[int] = None
    question_text: Optional[str] = None
    options: Optional[List[Any]] = None
    correct_answer: Optional[Any] = None
    explanation: Optional[str] = None
    status: Optional[str] = None
    is_final_release: Optional[bool] = None

class QuestionReviewRequest(BaseModel):
    status: str # "approved" or "rejected"
    comments: Optional[str] = None

class ReviewerAssignmentResponse(BaseModel):
    id: int
    reviewer_id: int
    reviewer_name: str
    question_ids: str
    access_status: str
    last_viewed: int
    risk_score: int

class RiskEventResponse(BaseModel):
    id: int
    staff_user_id: int
    staff_name: str
    role: str
    risk_score: int
    risk_level: str
    trigger_reason: str
    action_taken: str
    timestamp: int

class BlockedActionResponse(BaseModel):
    id: int
    staff_user_id: int
    staff_name: str
    attempted_action: str
    reason_blocked: str
    policy_rule: str
    timestamp: int

class StaffAuditLogResponse(BaseModel):
    id: int
    staff_user_id: int
    staff_name: str
    role: str
    event: str
    question_id: Optional[int] = None
    session_id: Optional[str] = None
    trace_token: Optional[str] = None
    timestamp: int

class StaffSecurityOverviewResponse(BaseModel):
    roles_overview: List[StaffUserResponse]
    reviewer_assignments: List[ReviewerAssignmentResponse]
    risk_alerts: List[RiskEventResponse]
    blocked_actions: List[BlockedActionResponse]
    staff_audit_trail: List[StaffAuditLogResponse]
    policy_status: PolicyStatus

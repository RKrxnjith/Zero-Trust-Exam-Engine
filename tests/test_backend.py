import pytest
import os
import sys
import time

# Add the backend directory to the path so we can import modules
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../backend')))

from app.exam.generator import FairExamFormGenerator
from app.db import database as app_db
from app.services.telemetry import evaluate_insider_risk
from app.main import app
from app.forensic import watermark, tracer
from fastapi.testclient import TestClient

def test_incident_severity():
    assert evaluate_insider_risk("uuid-1", [{"type": "heartbeat"}]) == 0
    assert evaluate_insider_risk("uuid-1", [{"type": "clipboard_attempt"}]) == 25
    assert evaluate_insider_risk("uuid-1", [{"type": "focus_loss"}]) == 10

def test_zwsp_uuid_encode_decode():
    original_uuid = "123e4567-e89b-12d3-a456-426614174000"
    encoded = watermark.encode_uuid_zwsp(original_uuid)
    
    text = f"Question text goes here.{encoded} And more text."
    decoded_md5 = watermark.decode_uuid_zwsp(text)
    assert decoded_md5 is not None

def test_ambiguous_leak_returns_none():
    leak = "This is a leaked question with no watermarks."
    result = tracer.trace_leak(leak)
    assert result["likely_source_session"] is None

def test_irt_paper_assembly():
    questions = [
        {"id": 1, "topic": "A"}, {"id": 2, "topic": "B"},
        {"id": 3, "topic": "A"}, {"id": 4, "topic": "B"},
        {"id": 5, "topic": "C"}
    ]
    
    paper = FairExamFormGenerator.generate_deterministic_paper(questions, "uuid-1", target_count=3)
    assert len(paper) == 3
    # Check deterministic behavior
    paper2 = FairExamFormGenerator.generate_deterministic_paper(questions, "uuid-1", target_count=3)
    assert paper == paper2

def test_paper_assembly_excludes_duplicate_question_content():
    questions = [
        {"id": 1, "topic": "Chemistry", "text": "What is the molecular formula of benzene?"},
        {"id": 2, "topic": "Chemistry", "text": "What is the molecular formula of benzene?"},
        {"id": 3, "topic": "Chemistry", "text": "What is the formula for water?"},
    ]
    paper = FairExamFormGenerator.generate_deterministic_paper(questions, "uuid-duplicate-content", target_count=3)

    assert len(paper) == 2
    assert len({FairExamFormGenerator.question_identity(question) for question in paper}) == 2

def test_database_creation():
    import asyncio
    async def run_test():
        await app_db.init_db()
        await app_db.seed_demo_data()
        all_q = await app_db.fetch_all_questions()
        assert len(all_q) >= 2
    
    asyncio.run(run_test())

def test_vercel_config_exists():
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    admin_dir = os.path.join(root_dir, 'admin')
    index_path = os.path.join(admin_dir, 'index.html')
    dashboard_path = os.path.join(admin_dir, 'dashboard.html')
    vercel_path = os.path.join(root_dir, 'vercel.json')
    assert os.path.exists(index_path)
    assert os.path.exists(dashboard_path)
    assert os.path.exists(vercel_path)

    with open(vercel_path, "r") as f:
        content = f.read()
        assert "dashboard.html" in content

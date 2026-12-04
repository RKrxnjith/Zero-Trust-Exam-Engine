"""Backward-compatible adapter for the canonical application database.

Legacy imports keep working, but no longer create a disconnected in-memory
identity/audit store.
"""
import time
import aiosqlite

from app.core.config import settings
from app.db.database import init_db, ensure_db_initialized
from app.services.audit import sign_audit_entry

SQLITE_TDE_KEY = settings.SQLITE_TDE_KEY

async def get_db():
    await ensure_db_initialized()
    db = await aiosqlite.connect(settings.DB_PATH)
    db.row_factory = aiosqlite.Row
    return db

async def init_volatile_db():
    """Historical name retained; initializes the canonical local database."""
    await init_db()
    return await get_db()

async def log_event(db: aiosqlite.Connection, event_type: str, student_uuid: str, details: str):
    timestamp = int(time.time())
    severity = "INFO"
    signature = sign_audit_entry(f"{timestamp}|{student_uuid}|{event_type}|{severity}|{details}")
    await db.execute('''INSERT INTO Audit_Logs
        (timestamp, actor_type, actor_id, event_type, student_uuid, detail, severity, signature)
        VALUES (?, 'student', ?, ?, ?, ?, ?, ?)''',
        (timestamp, student_uuid, event_type, student_uuid, details, severity, signature))
    await db.commit()

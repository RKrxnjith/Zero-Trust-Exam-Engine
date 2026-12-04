from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from typing import List
import hashlib
import time
import aiosqlite
from app.core.config import settings

router = APIRouter()

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                pass

manager = ConnectionManager()

@router.websocket("/telemetry")
async def websocket_endpoint(websocket: WebSocket):
    token = websocket.query_params.get("token", "")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    async with aiosqlite.connect(settings.DB_PATH) as db:
        row = await (await db.execute('''SELECT su.role, su.status FROM Staff_Sessions ss
            JOIN Staff_Users su ON su.id = ss.staff_user_id
            WHERE ss.token_hash = ? AND ss.revoked_at IS NULL AND ss.expires_at > ?''',
            (token_hash, int(time.time())))).fetchone()
    if not row or str(row[1]).lower() != 'active' or row[0] not in {'MAIN_ADMIN', 'EXAM_CONTROLLER', 'SECURITY_ADMIN'}:
        await websocket.close(code=4401, reason="Authorized staff session required")
        return
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

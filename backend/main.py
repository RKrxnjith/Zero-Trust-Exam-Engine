import os
import sys

# Ensure backend root is in sys.path
backend_dir = os.path.dirname(os.path.abspath(__file__))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from app.main import app
from app.services.telemetry import evaluate_insider_risk
from app.core.config import settings

# Legacy development harness compatibility. The deployed application is
# ``app.main:app`` and does not expose these unauthenticated admin operations.
if settings.IS_DEVELOPMENT:
    from fastapi import HTTPException, Response
    from app.forensic import tracer

    @app.post("/api/v1/admin/forensic-scan", include_in_schema=False)
    async def legacy_forensic_scan(payload: dict):
        leak_text = str(payload.get("leak_text", ""))
        if not leak_text.strip():
            raise HTTPException(status_code=400, detail="Empty leak_text provided")
        result = tracer.trace_leak(leak_text)
        return {"status": "matched", **result}

    @app.post("/api/v1/admin/t5-ceremony", include_in_schema=False)
    async def legacy_t5_ceremony(payload: dict):
        if not payload.get("key_a") or not payload.get("key_b"):
            raise HTTPException(status_code=400, detail="Missing required cryptographic keys.")
        return {"status": "unlocked"}

    @app.get("/.well-known/appspecific/com.chrome.devtools.json", include_in_schema=False)
    @app.get("/favicon.ico", include_in_schema=False)
    async def empty_browser_probe():
        return Response(status_code=204)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="127.0.0.1", port=8080, reload=True)

"""Compatibility entry point for the canonical Zero Trust Exam API.

The former hackathon API used a separate SQLAlchemy model and mock header
identity. Keeping this import path pointed at the FastAPI application prevents
two contradictory identity/question stores while preserving integrations that
launch ``nivasha.api.main:app``.
"""
from backend.app.main import app

__all__ = ["app"]

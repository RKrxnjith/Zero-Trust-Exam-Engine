import hashlib
import hmac
from app.core.config import settings

def sign_audit_entry(entry_str: str, secret: str | bytes | None = None) -> str:
    """Create an HMAC-SHA256 signature using the configured node audit key."""
    key = secret.encode("utf-8") if isinstance(secret, str) else (secret or settings.AUDIT_HMAC_KEY)
    return hmac.new(key, entry_str.encode("utf-8"), hashlib.sha256).hexdigest()

def verify_audit_signature(log: dict, secret: str | bytes | None = None) -> bool:
    entry_str = f"{log['timestamp']}|{log['student_uuid']}|{log['event_type']}|{log['severity']}|{log['detail']}"
    expected_sig = sign_audit_entry(entry_str, secret)
    return hmac.compare_digest(str(log.get('signature', '')), expected_sig)

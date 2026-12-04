import os
import tempfile

class Settings:
    PROJECT_NAME: str = "Nivasha Security Engine"
    API_V1_STR: str = "/api/v1"

    @property
    def APP_MODE(self) -> str:
        return os.environ.get("APP_MODE", "development").strip().lower()

    @property
    def IS_DEVELOPMENT(self) -> bool:
        return self.APP_MODE in {"development", "dev", "test"}

    @property
    def CORS_ORIGINS(self) -> list[str]:
        configured = os.environ.get("CORS_ORIGINS", "")
        if configured:
            return [item.strip() for item in configured.split(",") if item.strip()]
        return ["*"] if self.IS_DEVELOPMENT else ["null"]

    RISK_ALERT_THRESHOLD: int = int(os.environ.get("RISK_ALERT_THRESHOLD", "60"))
    RISK_AUTO_LOCK: bool = os.environ.get("RISK_AUTO_LOCK", "0") == "1"
    
    @property
    def SQLITE_TDE_KEY(self) -> bytes:
        env_key = os.environ.get("SQLITE_TDE_KEY") or os.environ.get("TDE_KEY")
        if env_key:
            return env_key.encode("utf-8")[:32].zfill(32)
        key_file = os.path.join(tempfile.gettempdir(), "nivasha_tde_key.txt") if self._is_vercel else os.path.join(self._base_dir, "tde_key.txt")
        if not os.path.exists(key_file):
            os.makedirs(os.path.dirname(key_file), exist_ok=True)
            with open(key_file, "w") as handle:
                handle.write(os.urandom(32).hex())
        with open(key_file, "r") as handle:
            return bytes.fromhex(handle.read().strip())
    
    # Use /tmp for serverless (Vercel) writable environment if needed
    _base_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
    _is_vercel = os.environ.get("VERCEL") == "1" or os.environ.get("AWS_LAMBDA_FUNCTION_NAME") is not None
    
    DB_PATH: str = os.path.join(tempfile.gettempdir(), "nivasha.db") if _is_vercel else os.path.join(_base_dir, "data", "nivasha.db")
    ADMIN_TOKEN_FILE: str = os.path.join(tempfile.gettempdir(), "admin_token.txt") if _is_vercel else os.path.join(_base_dir, "admin_token.txt")
    AUDIT_KEY_FILE: str = os.path.join(tempfile.gettempdir(), "audit_key.txt") if _is_vercel else os.path.join(_base_dir, "audit_key.txt")
    
    @property
    def ADMIN_TOKEN(self) -> str:
        if os.environ.get("ADMIN_TOKEN"):
            return os.environ["ADMIN_TOKEN"]
        if not os.path.exists(self.ADMIN_TOKEN_FILE):
            token = "admin-" + os.urandom(16).hex()
            os.makedirs(os.path.dirname(self.ADMIN_TOKEN_FILE), exist_ok=True)
            with open(self.ADMIN_TOKEN_FILE, "w") as f:
                f.write(token)
            return token
        with open(self.ADMIN_TOKEN_FILE, "r") as f:
            return f.read().strip()

    @property
    def AUDIT_HMAC_KEY(self) -> bytes:
        configured = os.environ.get("AUDIT_HMAC_KEY")
        if configured:
            return configured.encode("utf-8")
        if not os.path.exists(self.AUDIT_KEY_FILE):
            os.makedirs(os.path.dirname(self.AUDIT_KEY_FILE), exist_ok=True)
            with open(self.AUDIT_KEY_FILE, "w") as f:
                f.write(os.urandom(32).hex())
        with open(self.AUDIT_KEY_FILE, "r") as f:
            return bytes.fromhex(f.read().strip())

settings = Settings()

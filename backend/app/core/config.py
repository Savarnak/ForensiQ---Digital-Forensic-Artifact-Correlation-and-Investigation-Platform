from pydantic_settings import BaseSettings
from pydantic import Field, model_validator
from typing import Optional
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import os

# Project root directory calculation (independent of backend cwd or launch directory)
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent

DEFAULT_DEV_JWT_SECRET = "forensiq-default-dev-secret-do-not-use-in-production-change-me"
WEAK_JWT_SECRETS = {
    "",
    DEFAULT_DEV_JWT_SECRET,
    "replace-with-a-secure-random-64-char-hex-secret",
    "changeme",
    "secret",
}
MIN_PRODUCTION_JWT_SECRET_LENGTH = 32


class Settings(BaseSettings):
    PROJECT_NAME: str = "ForensiQ — Digital Forensic Artifact Correlation and Investigation Platform"
    API_V1_STR: str = "/api/v1"
    ENV: str = "development"
    DEBUG: bool = False  # Secure by default

    # CORS & Production Settings
    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"
    ENABLE_DOCS: Optional[bool] = None  # Defaults to True in development, False in production

    def is_production(self) -> bool:
        return (self.ENV or "").strip().lower() == "production"

    def is_docs_enabled(self) -> bool:
        if self.ENABLE_DOCS is not None:
            return bool(self.ENABLE_DOCS)
        return not self.is_production()

    def get_cors_origins(self) -> list[str]:
        raw = (self.ALLOWED_ORIGINS or "").strip()
        if raw == "*":
            if self.is_production():
                raise ValueError("ALLOWED_ORIGINS cannot be wildcard '*' in production.")
            return ["*"]
        origins = []
        for origin in raw.split(","):
            cleaned = origin.strip().rstrip("/")
            if cleaned:
                origins.append(cleaned)
        return origins
    
    # LLM Settings (disabled by default — Milestone 4A/4B)
    LLM_ENABLED: bool = False
    EXTERNAL_EVIDENCE_PROCESSING_APPROVED: bool = False
    LLM_PROVIDER: str = Field(default="", description="LLM provider: openai, gemini, google, ollama, anthropic")
    LLM_MODEL: str = ""
    LLM_API_KEY: Optional[str] = None
    GEMINI_API_KEY: Optional[str] = None
    LLM_TIMEOUT_SECONDS: int = 30
    LLM_MAX_INPUT_TOKENS: int = 12000
    LLM_MAX_OUTPUT_TOKENS: int = 2000
    LLM_MAX_REASONING_ITERATIONS: int = 2
    OPENAI_API_KEY: Optional[str] = None
    ANTHROPIC_API_KEY: Optional[str] = None
    GOOGLE_API_KEY: Optional[str] = None
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    DEFAULT_MODEL: str = ""
    
    # PostgreSQL Settings
    POSTGRES_USER: str = "argus_user"
    POSTGRES_PASSWORD: str = "argus_password"
    POSTGRES_DB: str = "argus_db"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    DATABASE_URL: Optional[str] = None
    USE_POSTGRES: bool = False
    ALLOW_SQLITE_IN_PRODUCTION: bool = False

    # PostgreSQL Pool, Timeout & Connectivity Resilience (D8.1B)
    DB_POOL_SIZE: int = Field(default=2, ge=1, le=20)
    DB_MAX_OVERFLOW: int = Field(default=3, ge=0, le=20)
    DB_POOL_TIMEOUT_SECONDS: float = Field(default=30.0, gt=0.0, le=120.0)
    DB_POOL_RECYCLE_SECONDS: int = Field(default=300, ge=30, le=3600)
    # asyncpg 0.32.0 defaults: timeout=60, command_timeout=None, statement_cache_size=100
    DB_CONNECT_TIMEOUT_SECONDS: float = Field(default=60.0, gt=0.0, le=180.0)
    DB_COMMAND_TIMEOUT_SECONDS: float = Field(default=60.0, gt=0.0, le=300.0)
    # None = auto (0 for PgBouncer/Neon '-pooler' hosts, asyncpg default otherwise)
    DB_STATEMENT_CACHE_SIZE: Optional[int] = Field(default=None, ge=0, le=1000)
    DB_CONNECT_MAX_RETRIES: int = Field(default=3, ge=1, le=10)
    DB_CONNECT_RETRY_BASE_DELAY_SECONDS: float = Field(default=1.0, ge=0.0, le=30.0)
    DB_CONNECT_RETRY_MAX_BACKOFF_SECONDS: float = Field(default=8.0, ge=0.0, le=60.0)
    # >= DB_CONNECT_TIMEOUT_SECONDS so single default runtime attempts are not prematurely clipped
    DB_CONNECT_RETRY_BUDGET_SECONDS: float = Field(default=60.0, gt=0.0, le=180.0)
    # Startup-specific bounded probe budget for Neon serverless cold starts on Render
    DB_STARTUP_ATTEMPT_TIMEOUT_SECONDS: float = Field(default=15.0, gt=0.0, le=60.0)
    DB_STARTUP_RETRY_BUDGET_SECONDS: float = Field(default=45.0, gt=0.0, le=180.0)
    DB_HEALTH_CACHE_TTL_SECONDS: float = Field(default=15.0, ge=0.0, le=120.0)
    
    # Neo4j Settings
    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "argus_graph_password"
    
    # Qdrant Settings
    QDRANT_HOST: str = "localhost"
    QDRANT_PORT: int = 6333
    QDRANT_API_KEY: Optional[str] = None
    
    # Storage Paths (anchored to canonical project root)
    EVIDENCE_STORAGE_BACKEND: str = "local"  # "local" or "s3"
    EVIDENCE_STORAGE_PATH: str = str(PROJECT_ROOT / "data" / "evidence")
    EVIDENCE_CACHE_PATH: str = str(PROJECT_ROOT / "data" / "evidence_cache")
    SYNTHETIC_DATA_PATH: str = str(PROJECT_ROOT / "data" / "synthetic")

    # S3-Compatible Object Storage (Neon Object Storage)
    S3_ENDPOINT_URL: Optional[str] = None
    S3_BUCKET_NAME: Optional[str] = None
    S3_REGION: str = "us-east-1"
    S3_ACCESS_KEY_ID: Optional[str] = None
    S3_SECRET_ACCESS_KEY: Optional[str] = None

    # Audio Forensics Module Settings
    AUDIO_MODELS_ROOT: str = str(PROJECT_ROOT / "models")
    AUDIO_MAX_FILE_SIZE_BYTES: int = 50 * 1024 * 1024  # 50 MB
    AUDIO_MAX_DURATION_SEC: float = 1800.0  # 30 minutes
    AUDIO_TARGET_SAMPLE_RATE: int = 16000
    AUDIO_RUNTIME_PYTHON: str = str(PROJECT_ROOT / "backend" / "venv-audio" / "Scripts" / "python.exe")
    AUDIO_DIARIZATION_RUNTIME_PYTHON: str = str(PROJECT_ROOT / "backend" / "venv-diarization-v4" / "Scripts" / "python.exe")
    AUDIO_ALLOW_PRETRAINED_FALLBACK: bool = False
    AUDIO_SUBPROCESS_INTEGRATION_ENABLED: bool = False
    AUDIO_INVESTIGATION_INTEGRATION_ENABLED: bool = False
    AUDIO_MEMORY_RECOVERY_TIMEOUT_SEC: float = Field(default=10.0, ge=0.0, le=60.0)
    AUDIO_MEMORY_POLL_INTERVAL_SEC: float = Field(default=0.5, gt=0.0, le=5.0)
    AUDIO_ASR_BACKEND: str = "auto"  # local_checkpoint | huggingface | auto | disabled
    AUDIO_ASR_MODEL_PATH: str = str(PROJECT_ROOT / "models" / "asr" / "checkpoints" / "latest")
    AUDIO_ASR_TOKENIZER_PATH: str = str(PROJECT_ROOT / "models" / "asr" / "tokenizer")
    AUDIO_ASR_BASE_MODEL: str = "openai/whisper-small"
    AUDIO_DIARIZATION_BACKEND: str = "auto"  # pyannote_community_1_safe | pyannote | speechbrain_vad | auto | disabled
    AUDIO_DIARIZATION_MODEL_ID: str = "pyannote/speaker-diarization-community-1"
    AUDIO_DIARIZATION_SAFE_MODEL_PATH: str = str(PROJECT_ROOT / "models" / "diarization" / "checkpoints" / "community_1_safe")
    AUDIO_DIARIZATION_PLDA_PATH: str = str(PROJECT_ROOT / "models" / "diarization" / "checkpoints" / "community_1" / "plda")
    AUDIO_EVENT_BACKEND: str = "auto"  # local_checkpoint | huggingface | yamnet | auto | disabled
    AUDIO_EVENT_MODEL_PATH: str = str(PROJECT_ROOT / "models" / "audio_classification" / "checkpoints" / "latest")
    AUDIO_EVENT_BASE_MODEL: str = "MIT/ast-finetuned-audioset-10-10-0.4593"
    AUDIO_EVENT_THRESHOLD: float = 0.35
    HF_TOKEN: Optional[str] = None

    # Authentication & JWT Settings
    JWT_SECRET_KEY: str = Field(default=DEFAULT_DEV_JWT_SECRET, description="JWT HMAC secret key")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    PASSWORD_MIN_LENGTH: int = 8

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "extra": "ignore",
        "hide_input_in_errors": True,
    }

    @model_validator(mode="after")
    def _enforce_production_settings(self) -> "Settings":
        self.validate_production_security()
        return self

    def validate_production_security(self) -> None:
        """Fail closed when ENV=production lacks strong secrets, safe CORS, or non-debug mode."""
        if not self.is_production():
            return

        if self.DEBUG:
            raise ValueError("Production startup blocked: DEBUG must be False when ENV=production.")

        secret = (self.JWT_SECRET_KEY or "").strip()
        if secret in WEAK_JWT_SECRETS or len(secret) < MIN_PRODUCTION_JWT_SECRET_LENGTH:
            raise ValueError(
                f"Production startup blocked: JWT_SECRET_KEY must be configured via environment "
                f"with at least {MIN_PRODUCTION_JWT_SECRET_LENGTH} characters and must not use a default/weak value."
            )

        origins = self.get_cors_origins()
        if not origins or "*" in origins or "null" in origins:
            raise ValueError(
                "Production startup blocked: ALLOWED_ORIGINS must list explicit origin URLs (no wildcard '*' or empty list)."
            )
        for origin in origins:
            if not (origin.startswith("https://") or origin.startswith("http://")):
                raise ValueError(
                    f"Production startup blocked: Invalid CORS origin '{origin}'. Expected explicit http(s):// origin."
                )

        # Enforce explicit non-ephemeral database configuration in production (no silent SQLite fallback)
        db_url = self.get_database_url()
        if db_url.startswith("sqlite") and not self.ALLOW_SQLITE_IN_PRODUCTION:
            raise ValueError(
                "Production startup blocked: DATABASE_URL (PostgreSQL) must be configured when ENV=production; "
                "silent SQLite fallback is disabled."
            )

        if (self.EVIDENCE_STORAGE_BACKEND or "local").strip().lower() == "s3":
            missing_s3 = [
                k for k in ("S3_ENDPOINT_URL", "S3_BUCKET_NAME", "S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY")
                if not (getattr(self, k, None) or "").strip()
            ]
            if missing_s3:
                raise ValueError(
                    f"Production startup blocked: Missing S3 configuration for EVIDENCE_STORAGE_BACKEND=s3: {', '.join(missing_s3)}"
                )

    @staticmethod
    def normalize_database_url(raw_url: str) -> str:
        """
        Normalizes Neon / Render / Heroku PostgreSQL URLs for asyncpg compatibility:
        - Converts postgres:// and postgresql:// schemes to postgresql+asyncpg://
        - Converts libpq sslmode query parameters to asyncpg-compatible ssl parameter
        - Strips channel_binding parameter (unsupported by asyncpg)
        """
        url = (raw_url or "").strip()
        if url.startswith("postgres://"):
            url = "postgresql+asyncpg://" + url[len("postgres://"):]
        elif url.startswith("postgresql://"):
            url = "postgresql+asyncpg://" + url[len("postgresql://"):]

        if url.startswith("postgresql+asyncpg://"):
            parts = urlsplit(url)
            if parts.query:
                query_items = []
                for k, v in parse_qsl(parts.query, keep_blank_values=True):
                    kl = k.lower()
                    if kl == "sslmode":
                        mapped = "disable" if v.lower() == "disable" else "require"
                        query_items.append(("ssl", mapped))
                    elif kl == "channel_binding":
                        continue
                    else:
                        query_items.append((k, v))
                url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query_items), parts.fragment))
        return url

    def get_database_url(self) -> str:
        if self.DATABASE_URL:
            return self.normalize_database_url(self.DATABASE_URL)
        use_pg = self.USE_POSTGRES or (os.getenv("USE_POSTGRES", "false").lower() in ("true", "1", "yes"))
        if use_pg:
            return f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        if self.is_production() and not self.ALLOW_SQLITE_IN_PRODUCTION:
            raise ValueError(
                "Production database configuration missing: Set DATABASE_URL (PostgreSQL) when ENV=production. "
                "Silent SQLite fallback is prohibited."
            )
        db_path = (PROJECT_ROOT / "argus_local.db").resolve()
        return f"sqlite+aiosqlite:///{db_path.as_posix()}"

    def get_redacted_database_url(self) -> str:
        """Returns database URL with any embedded password masked for safe logging."""
        raw_url = self.get_database_url()
        if raw_url.startswith("sqlite"):
            return raw_url
        try:
            parts = urlsplit(raw_url)
            if parts.password:
                user = parts.username or ""
                host = parts.hostname or ""
                port = f":{parts.port}" if parts.port else ""
                netloc = f"{user}:***@{host}{port}"
                return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
        except Exception:
            pass
        return "<database-url-redacted>"

settings = Settings()

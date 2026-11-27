from pydantic_settings import BaseSettings
from pydantic import Field
from typing import Optional
from pathlib import Path
import os

# Project root directory calculation (independent of backend cwd or launch directory)
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent

class Settings(BaseSettings):
    PROJECT_NAME: str = "ForensiQ — Digital Forensic Artifact Correlation and Investigation Platform"
    API_V1_STR: str = "/api/v1"
    ENV: str = "development"
    DEBUG: bool = False  # Secure by default

    # CORS & Production Settings
    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"
    ENABLE_DOCS: bool = True  # Can be disabled in production

    def get_cors_origins(self) -> list[str]:
        if self.ALLOWED_ORIGINS.strip() == "*":
            # If explicit wildcard requested in non-credentialed mode
            return ["*"]
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]
    
    # LLM Settings
    LLM_PROVIDER: str = Field(default="openai", description="LLM provider: openai, anthropic, ollama, google")
    OPENAI_API_KEY: Optional[str] = None
    ANTHROPIC_API_KEY: Optional[str] = None
    GOOGLE_API_KEY: Optional[str] = None
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    DEFAULT_MODEL: str = "gpt-4o"
    
    # PostgreSQL Settings
    POSTGRES_USER: str = "argus_user"
    POSTGRES_PASSWORD: str = "argus_password"
    POSTGRES_DB: str = "argus_db"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    DATABASE_URL: Optional[str] = None
    
    # Neo4j Settings
    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "argus_graph_password"
    
    # Qdrant Settings
    QDRANT_HOST: str = "localhost"
    QDRANT_PORT: int = 6333
    QDRANT_API_KEY: Optional[str] = None
    
    # Storage Paths (anchored to canonical project root)
    EVIDENCE_STORAGE_PATH: str = str(PROJECT_ROOT / "data" / "evidence")
    SYNTHETIC_DATA_PATH: str = str(PROJECT_ROOT / "data" / "synthetic")

    # Authentication & JWT Settings
    JWT_SECRET_KEY: str = Field(default="forensiq-default-dev-secret-do-not-use-in-production-change-me", description="JWT HMAC secret key")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    PASSWORD_MIN_LENGTH: int = 8

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "extra": "ignore"
    }

    def get_database_url(self) -> str:
        if self.DATABASE_URL:
            return self.DATABASE_URL
        if os.getenv("USE_POSTGRES", "false").lower() in ("true", "1", "yes"):
            return f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        db_path = (PROJECT_ROOT / "argus_local.db").resolve()
        return f"sqlite+aiosqlite:///{db_path.as_posix()}"

settings = Settings()

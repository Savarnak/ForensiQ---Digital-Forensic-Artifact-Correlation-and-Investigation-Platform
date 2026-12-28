from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from contextlib import asynccontextmanager

from app.core.config import settings
from app.core.logging import setup_logging, logger
from app.core.database import init_db
from app.core.neo4j import neo4j_client
from app.core.qdrant import qdrant_client
from app.api.router import api_router

setup_logging()

@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_production_security()
    logger.info("Initializing ForensiQ Backend Foundation...")
    await init_db()
    await neo4j_client.connect()
    qdrant_client.connect()
    logger.info("ForensiQ Backend Foundation Startup Complete.")
    yield
    logger.info("Shutting down ForensiQ Backend Services...")
    await neo4j_client.close()

# Fail closed before initializing docs/CORS if production config is unsafe
settings.validate_production_security()

# Configure documentation availability based on environment & setting
docs_enabled = settings.is_docs_enabled()
docs_url = "/api/docs" if docs_enabled else None
redoc_url = "/api/redoc" if docs_enabled else None
openapi_url = "/api/openapi.json" if docs_enabled else None

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=openapi_url,
    docs_url=docs_url,
    redoc_url=redoc_url,
    lifespan=lifespan
)

cors_origins = settings.get_cors_origins()
# If origins contains "*", allow_credentials cannot be True per CORS RFC
allow_credentials = "*" not in cors_origins
allowed_headers = ["Authorization", "Content-Type", "Accept", "Origin"]
if not settings.is_production():
    allowed_headers.append("X-Test-User-Id")

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=allow_credentials,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=allowed_headers,
)
app.add_middleware(GZipMiddleware, minimum_size=1024)

# Mount API routers on /api and /api/v1 for full route compatibility
app.include_router(api_router, prefix="/api")
app.include_router(api_router, prefix="/api/v1")

@app.get("/")
async def root():
    return {
        "title": settings.PROJECT_NAME,
        "docs": docs_url,
        "status": "online"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)

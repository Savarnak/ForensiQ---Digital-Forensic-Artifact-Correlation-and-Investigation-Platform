from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError, TimeoutError as SATimeoutError

from app.core.config import settings
from app.core.logging import setup_logging, logger
from app.core.database import classify_db_error, init_db, startup_state
from app.core.neo4j import neo4j_client
from app.core.qdrant import qdrant_client
from app.api.router import api_router

setup_logging()

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("[startup] stage=config_validation")
    settings.validate_production_security()
    logger.info("[startup] stage=database_init")
    try:
        await init_db()
    except Exception as exc:
        category, is_transient = classify_db_error(exc)
        startup_state["initialized"] = False
        startup_state["db_ready"] = False
        startup_state["last_error_category"] = category
        if not settings.is_production() or not is_transient:
            logger.error(
                f"[startup] stage=database_init status=FATAL category={category} transient={is_transient}"
            )
            raise
        logger.warning(
            f"[startup] stage=database_init status=DEGRADED category={category} "
            "(readiness endpoint will report 503 until database recovers)"
        )
    logger.info("[startup] stage=optional_services")
    await neo4j_client.connect()
    qdrant_client.connect()
    logger.info("[startup] stage=complete")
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


@app.exception_handler(OperationalError)
@app.exception_handler(InterfaceError)
@app.exception_handler(SATimeoutError)
@app.exception_handler(DBAPIError)
async def _handle_transient_db_error(request: Request, exc: Exception):
    category, is_transient = classify_db_error(exc)
    if is_transient:
        logger.warning(f"Transient DB error on {request.method} {request.url.path}: category={category}")
        return JSONResponse(
            status_code=503,
            content={"detail": "Database temporarily unavailable. Please retry shortly."},
        )
    logger.error(f"Permanent DB error on {request.method} {request.url.path}: category={category}")
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal database error occurred."},
    )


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

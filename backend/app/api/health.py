from fastapi import APIRouter
from fastapi.responses import JSONResponse
from app.core.config import settings
from app.core.database import check_readiness_cached, startup_state
from app.core.neo4j import neo4j_client, HAS_NEO4J
from app.core.qdrant import qdrant_client, HAS_QDRANT

router = APIRouter(prefix="/health", tags=["Health & System Status"])


def _db_type_label() -> str:
    return "sqlite" if settings.get_database_url().startswith("sqlite") else "postgresql"


@router.get("/live")
async def check_liveness():
    """Process liveness check: zero DB queries, zero model/migration work."""
    return {
        "status": "alive",
        "service": settings.PROJECT_NAME,
        "environment": settings.ENV,
    }


@router.get("/ready")
async def check_readiness():
    """
    Readiness check: confirms database connectivity (cached read-only SELECT 1)
    and initialization/schema state. Returns HTTP 503 when dependencies are unavailable.
    Never triggers migrations, DDL, model loading, or evidence ingestion.
    """
    probe = await check_readiness_cached()
    is_ready = bool(probe["db_ready"]) and (
        bool(probe["schema_verified"]) or not settings.is_production()
    )
    payload = {
        "status": "ready" if is_ready else "not_ready",
        "service": settings.PROJECT_NAME,
        "environment": settings.ENV,
        "database": {
            "status": "ready" if probe["db_ready"] else "unavailable",
            "type": _db_type_label(),
        },
        "schema_verified": bool(probe["schema_verified"]),
    }
    return JSONResponse(status_code=200 if is_ready else 503, content=payload)


@router.get("")
async def check_health():
    """
    Backward-compatible ForensiQ health check endpoint.
    Reports current initialization/DB readiness without exposing secrets or running DDL.
    """
    neo4j_mode = "connected" if neo4j_client.connected else ("emulated" if not HAS_NEO4J else "disconnected")
    qdrant_mode = "connected" if qdrant_client.connected else ("emulated" if not HAS_QDRANT else "disconnected")

    db_ready = True if not startup_state["initialized"] and not settings.is_production() else bool(startup_state["db_ready"])
    schema_ok = True if not settings.is_production() else bool(startup_state["schema_verified"])
    is_ready = db_ready and schema_ok

    return {
        "status": "ready" if is_ready else "degraded",
        "service": settings.PROJECT_NAME,
        "environment": settings.ENV,
        "llm_provider": settings.LLM_PROVIDER,
        "database": {
            "status": "ready" if db_ready else "unavailable",
            "type": _db_type_label(),
        },
        "services": {
            "neo4j": {
                "connected": neo4j_client.connected,
                "mode": neo4j_mode,
            },
            "qdrant": {
                "connected": qdrant_client.connected,
                "mode": qdrant_mode,
            },
        },
        "neo4j_connected": neo4j_client.connected,
        "qdrant_connected": qdrant_client.connected,
    }

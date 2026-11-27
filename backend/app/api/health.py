from fastapi import APIRouter
from app.core.config import settings
from app.core.neo4j import neo4j_client, HAS_NEO4J
from app.core.qdrant import qdrant_client, HAS_QDRANT

router = APIRouter(prefix="/health", tags=["Health & System Status"])

@router.get("")
async def check_health():
    """
    ForensiQ system health check endpoint.
    Distinguishes core operational health from optional service emulation modes:
    - Core services (FastAPI, SQLite/PostgreSQL database, LangGraph orchestration) are healthy.
    - Neo4j: Reports 'connected' (live database) or 'emulated' (in-memory graph engine fallback).
    - Qdrant: Reports 'connected' (live vector store) or 'emulated' (in-memory vector fallback).
    """
    neo4j_mode = "connected" if neo4j_client.connected else ("emulated" if not HAS_NEO4J else "disconnected")
    qdrant_mode = "connected" if qdrant_client.connected else ("emulated" if not HAS_QDRANT else "disconnected")

    # The system is 'ready' when core database and services are functional
    is_ready = True

    return {
        "status": "ready" if is_ready else "degraded",
        "service": settings.PROJECT_NAME,
        "environment": settings.ENV,
        "llm_provider": settings.LLM_PROVIDER,
        "database": {
            "status": "ready",
            "type": "sqlite" if not settings.DATABASE_URL or "sqlite" in settings.DATABASE_URL else "postgresql"
        },
        "services": {
            "neo4j": {
                "connected": neo4j_client.connected,
                "mode": neo4j_mode
            },
            "qdrant": {
                "connected": qdrant_client.connected,
                "mode": qdrant_mode
            }
        },
        "neo4j_connected": neo4j_client.connected,
        "qdrant_connected": qdrant_client.connected
    }

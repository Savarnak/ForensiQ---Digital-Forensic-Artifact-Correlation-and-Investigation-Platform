from fastapi import APIRouter
from app.api import health, cases, evidence, goals, investigations, leads, orchestrator, timeline, analysis, auth, anomalies, audio

api_router = APIRouter()

# Authentication & Identity Routes
api_router.include_router(auth.router)

# Include Phase 1 Core REST API routers
api_router.include_router(cases.router)
api_router.include_router(evidence.router)
api_router.include_router(goals.router)
api_router.include_router(investigations.router)
api_router.include_router(health.router)
api_router.include_router(leads.router)
api_router.include_router(orchestrator.router)
api_router.include_router(timeline.router)
api_router.include_router(analysis.router)
api_router.include_router(anomalies.router)

# Audio Forensics Module Routes
api_router.include_router(audio.router)

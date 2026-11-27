from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any, Optional
import os

from app.core.database import get_db
from app.core.auth import get_current_user
from app.models.user import User
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.evidence.timeline_engine import TimelineEngine
from app.evidence.forensic_timeline_engine import ForensicTimelineEngine
from app.services.authorization_service import AuthorizationService
from app.core.logging import logger

router = APIRouter(prefix="/cases", tags=["Timeline Engine"])

@router.get("/{case_id}/timeline")
async def get_case_timeline(
    case_id: str,
    category: Optional[str] = None,
    source_filename: Optional[str] = None,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    GET /api/cases/{case_id}/timeline
    Returns a chronological investigation timeline for an authorized case.
    Separates verified dated chronological events from undated shell activity.
    """
    if current_user:
        case_obj = await AuthorizationService.get_authorized_case(db=db, case_id=case_id, user=current_user)
    else:
        # 1. Fetch Case
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Target case not found.")

    # 2. Fetch Evidence
    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
    evidence_items = ev_res.scalars().all()
    ev_list = [
        {
            "id": e.id,
            "evidence_id": e.id,
            "file_name": e.file_name,
            "file_path": e.file_path,
            "file_type": e.file_type,
            "mime_type": e.mime_type,
            "extracted_metadata": e.extracted_metadata
        }
        for e in evidence_items
    ]

    # 3. Reconstruct via ForensicTimelineEngine
    recon = ForensicTimelineEngine.reconstruct_from_artifacts(
        evidence_items=ev_list,
        case_id=case_id
    )

    dated = [e.model_dump() for e in recon.get("dated_events", [])]
    undated = [e.model_dump() for e in recon.get("undated_events", [])]

    # Optional server-side filtering
    if category:
        dated = [e for e in dated if e.get("category", "").upper() == category.upper()]
        undated = [e for e in undated if e.get("category", "").upper() == category.upper()]
    if source_filename:
        dated = [e for e in dated if source_filename.lower() in e.get("source_filename", "").lower()]
        undated = [e for e in undated if source_filename.lower() in e.get("source_filename", "").lower()]

    return {
        "status": "success",
        "case_id": case_id,
        "case_number": case_obj.case_number,
        "title": case_obj.title,
        "total_events": len(dated) + len(undated),
        "total_dated": len(dated),
        "total_undated": len(undated),
        "dated_events": dated,
        "undated_activity": undated,
        "timeline": dated,  # Backward compatibility
    }

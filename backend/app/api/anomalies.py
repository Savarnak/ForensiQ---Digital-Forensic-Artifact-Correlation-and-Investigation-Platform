"""
Forensic Anomaly Review & Retrieval API Router.
ForensiQ Phase 8.4.4.

Provides:
- GET /api/cases/{case_id}/anomalies (filtered by category, severity, status)
- POST /api/cases/{case_id}/anomalies/{anomaly_id}/review (human reviewer review workflow)
"""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from pydantic import BaseModel

from app.core.database import get_db
from app.core.auth import get_current_user
from app.models.user import User
from app.models.case import Case
from app.models.evidence import Evidence
from app.evidence.forensic_anomaly_engine import ForensicAnomalyDetectionEngine
from app.services.authorization_service import AuthorizationService
from app.services.audit_service import AuditService
from app.core.logging import logger

router = APIRouter(prefix="/cases", tags=["Forensic Anomaly Engine"])

# In-memory review state overlay for experimental investigations
_ANOMALY_REVIEW_OVERLAYS: Dict[str, Dict[str, Any]] = {}

class AnomalyReviewRequest(BaseModel):
    action: str  # MARK_FOR_INVESTIGATION, CONFIRM_OBSERVATION, REJECT_UNSUPPORTED, REQUEST_ADDITIONAL_EVIDENCE
    notes: Optional[str] = None

@router.get("/{case_id}/anomalies")
async def get_case_anomalies(
    case_id: str,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    verification_status: Optional[str] = None,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Returns explainable evidence anomalies for an authorized case.
    """
    if current_user:
        case_obj = await AuthorizationService.get_authorized_case(db=db, case_id=case_id, user=current_user)
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Case not found.")

    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
    evidence_items = [
        {
            "id": e.id,
            "file_name": e.file_name,
            "file_path": e.file_path,
            "file_type": e.file_type,
            "hash_sha256": e.hash_sha256,
            "extracted_metadata": e.extracted_metadata,
        }
        for e in ev_res.scalars().all()
    ]

    from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004
    from app.services.lead_service import LeadService
    from app.models.finding import Finding

    case_profile = LeadService.get_case_profile(case_obj, evidence_items)
    if case_profile == CASE_PROFILE_WINDOWS_004:
        # Never run Linux ForensicAnomalyDetectionEngine on Windows Case 004
        find_res = await db.execute(
            select(Finding).filter(Finding.case_id == case_id, Finding.finding_type == "WINDOWS_ANOMALY")
        )
        items = []
        for f in find_res.scalars().all():
            content = dict(f.content) if isinstance(f.content, dict) else {}
            aid = str(content.get("anomaly_id") or f.id)
            d = {
                "anomaly_id": aid,
                "case_id": case_id,
                "anomaly_category": content.get("category") or content.get("anomaly_category") or "WINDOWS_ANOMALY",
                "severity": content.get("severity") or "LOW",
                "title": content.get("title") or "Windows anomaly observation",
                "explanation": content.get("explanation") or "",
                "alternative_explanation": content.get("alternative_explanation") or "",
                "evidence_ids": content.get("evidence_ids") or [],
                "verification_status": content.get("verification_status") or "PENDING_REVIEW",
                "record_kind": (
                    "PARSER_LIMITATION"
                    if str(content.get("category") or content.get("anomaly_category") or "").upper() == "PARTIAL_PARSER_COVERAGE"
                    else "UNUSUAL_OBSERVATION"
                ),
            }
            overlay = _ANOMALY_REVIEW_OVERLAYS.get(aid)
            if overlay:
                d.update(overlay)
            items.append(d)
    else:
        result = ForensicAnomalyDetectionEngine.detect_anomalies(evidence_items=evidence_items, case_id=case_id)
        anomalies = result.get("anomalies", [])

        # Apply overlay reviews if any
        items = []
        for a in anomalies:
            d = a.model_dump()
            overlay = _ANOMALY_REVIEW_OVERLAYS.get(a.anomaly_id)
            if overlay:
                d.update(overlay)
            items.append(d)

    # Server-side filters
    if category and category.upper() != "ALL":
        items = [i for i in items if i.get("anomaly_category", "").upper() == category.upper()]
    if severity and severity.upper() != "ALL":
        items = [i for i in items if i.get("severity", "").upper() == severity.upper()]
    if verification_status and verification_status.upper() != "ALL":
        items = [i for i in items if i.get("verification_status", "").upper() == verification_status.upper()]

    return {
        "status": "success",
        "case_id": case_id,
        "total_anomalies": len(items),
        "anomalies": items
    }


@router.post("/{case_id}/anomalies/{anomaly_id}/review")
async def review_case_anomaly(
    case_id: str,
    anomaly_id: str,
    review_req: AnomalyReviewRequest,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Records human investigator review for an evidence anomaly.
    Preserves original AI-generated record and logs audit trail.
    """
    user_name = current_user.username if current_user else "investigator"
    if current_user:
        await AuthorizationService.get_authorized_case(
            db=db, case_id=case_id, user=current_user, require_investigator_ownership=True
        )

    valid_actions = {
        "MARK_FOR_INVESTIGATION": "MARKED_FOR_INVESTIGATION",
        "CONFIRM_OBSERVATION": "CONFIRMED_OBSERVATION",
        "REJECT_UNSUPPORTED": "REJECTED",
        "REQUEST_ADDITIONAL_EVIDENCE": "ADDITIONAL_EVIDENCE_REQUESTED"
    }

    if review_req.action not in valid_actions:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid review action '{review_req.action}'. Allowed: {list(valid_actions.keys())}"
        )

    new_status = valid_actions[review_req.action]
    review_ts = datetime.now(timezone.utc).isoformat()

    _ANOMALY_REVIEW_OVERLAYS[anomaly_id] = {
        "verification_status": new_status,
        "reviewer_identity": user_name,
        "reviewer_action": review_req.action,
        "reviewer_notes": review_req.notes,
        "review_timestamp": review_ts
    }

    # Record tamper-evident audit event
    await AuditService.record_event(
        db=db,
        case_id=case_id,
        event_type="ANOMALY_HUMAN_REVIEW",
        actor=user_name,
        details={
            "anomaly_id": anomaly_id,
            "action": review_req.action,
            "new_status": new_status,
            "notes": review_req.notes
        }
    )
    await db.commit()

    return {
        "status": "success",
        "anomaly_id": anomaly_id,
        "updated_status": new_status,
        "reviewed_by": user_name,
        "review_timestamp": review_ts
    }

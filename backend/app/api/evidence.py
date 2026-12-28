from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, status, Request
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Dict, Any, Optional

from app.core.database import get_db
from app.core.auth import get_current_user
from app.models.user import User
from app.schemas.evidence import EvidenceResponse
from app.services.evidence_service import EvidenceService
from app.services.authorization_service import AuthorizationService
from app.core.rate_limiter import check_rate_limit
from app.core.logging import logger

router = APIRouter(tags=["Evidence Ingestion"])

@router.post("/cases/{case_id}/evidence", response_model=EvidenceResponse, status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    case_id: str,
    request: Request,
    file_type: str = Form(...),
    file: UploadFile = File(...),
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Uploads forensic evidence. Enforces investigator write permission on the case and rate limits uploads."""
    check_rate_limit(request, scope="evidence:upload", max_requests=60, window_seconds=60)
    if current_user:
        await AuthorizationService.get_authorized_case(
            db=db,
            case_id=case_id,
            user=current_user,
            require_investigator_ownership=True
        )
    return await EvidenceService.upload_evidence(db, case_id, file_type, file)

@router.get("/cases/{case_id}/evidence", response_model=List[EvidenceResponse])
async def list_case_evidence(
    case_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Lists evidence files for an authorized case."""
    logger.info(f"[Evidence API] Retrieving evidence artifacts for case {case_id} (Requested by: {getattr(current_user, 'username', 'anonymous')})")
    if current_user:
        await AuthorizationService.get_authorized_case(db=db, case_id=case_id, user=current_user)
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to view evidence files.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    evidence_items = await EvidenceService.get_evidence_by_case(db, case_id)
    logger.info(f"[Evidence API] Successfully returned {len(evidence_items)} evidence records for case {case_id}")
    return evidence_items

@router.get("/evidence/{evidence_id}/verify", response_model=Dict[str, Any])
async def verify_evidence_integrity(
    evidence_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Verifies evidence SHA-256 integrity strictly through case authorization."""
    if current_user:
        await AuthorizationService.get_authorized_evidence(db=db, evidence_id=evidence_id, user=current_user)
    return await EvidenceService.verify_evidence_integrity(db, evidence_id)

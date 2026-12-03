from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional

from app.core.auth import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.schemas.investigation import InvestigationRunCreate, InvestigationRunResponse
from app.services.authorization_service import AuthorizationService
from app.services.investigation_service import InvestigationService

router = APIRouter(tags=["Investigation Runs"])

@router.post("/cases/{case_id}/investigations", response_model=InvestigationRunResponse, status_code=status.HTTP_201_CREATED)
async def create_investigation_run(
    case_id: str,
    payload: Optional[InvestigationRunCreate] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    await AuthorizationService.get_authorized_case(
        db=db, case_id=case_id, user=current_user, require_investigator_ownership=True
    )
    return await InvestigationService.create_investigation_run(db, case_id, payload)

@router.get("/cases/{case_id}/investigations", response_model=List[InvestigationRunResponse])
async def list_investigation_runs(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    await AuthorizationService.get_authorized_case(
        db=db, case_id=case_id, user=current_user, require_investigator_ownership=False
    )
    return await InvestigationService.get_investigation_runs_by_case(db, case_id)

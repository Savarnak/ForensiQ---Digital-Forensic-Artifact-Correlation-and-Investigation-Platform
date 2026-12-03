from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List

from app.core.auth import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.schemas.goal import InvestigationGoalCreate, InvestigationGoalResponse
from app.services.authorization_service import AuthorizationService
from app.services.goal_service import GoalService

router = APIRouter(tags=["Investigation Goals"])

@router.post("/cases/{case_id}/goals", response_model=InvestigationGoalResponse, status_code=status.HTTP_201_CREATED)
async def create_goal(
    case_id: str,
    payload: InvestigationGoalCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    await AuthorizationService.get_authorized_case(
        db=db, case_id=case_id, user=current_user, require_investigator_ownership=True
    )
    return await GoalService.create_goal(db, case_id, payload)

@router.get("/cases/{case_id}/goals", response_model=List[InvestigationGoalResponse])
async def list_goals(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    await AuthorizationService.get_authorized_case(
        db=db, case_id=case_id, user=current_user, require_investigator_ownership=False
    )
    return await GoalService.get_goals_by_case(db, case_id)

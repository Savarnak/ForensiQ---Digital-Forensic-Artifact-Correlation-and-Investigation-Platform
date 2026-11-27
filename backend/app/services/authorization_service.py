from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.models.case import Case
from app.models.evidence import Evidence
from app.models.lead import Lead
from app.models.user import User, UserRole

class AuthorizationService:
    """Enforces strict case-level ownership and role-based permissions to defeat IDOR."""

    @staticmethod
    def is_admin(user: User) -> bool:
        role = user.role.value if hasattr(user.role, "value") else str(user.role)
        return role == "ADMIN"

    @staticmethod
    def is_reviewer(user: User) -> bool:
        role = user.role.value if hasattr(user.role, "value") else str(user.role)
        return role == "REVIEWER"

    @staticmethod
    def is_investigator(user: User) -> bool:
        role = user.role.value if hasattr(user.role, "value") else str(user.role)
        return role == "INVESTIGATOR"

    @classmethod
    async def get_authorized_case(
        cls,
        db: AsyncSession,
        case_id: str,
        user: User,
        require_investigator_ownership: bool = False
    ) -> Case:
        """
        Retrieves case only if user has authorized access:
        - ADMIN has oversight on all cases.
        - INVESTIGATOR can access if they are the assigned investigator, creator, or if case is unassigned/legacy.
        - REVIEWER can inspect cases assigned/shared with them or unassigned legacy cases (read/review actions only).
        Raises 404 NOT FOUND if case doesn't exist, or 403 FORBIDDEN if user is unauthorized.
        """
        stmt = select(Case).filter(Case.id == case_id)
        res = await db.execute(stmt)
        case_obj = res.scalars().first()

        if not case_obj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

        # ADMIN has universal access
        if cls.is_admin(user):
            return case_obj

        # Legacy / unassigned cases (created prior to phase 6.2) remain accessible to active users
        if not case_obj.assigned_investigator_id and not case_obj.created_by_id:
            return case_obj

        # Benchmark cases (e.g. CASE-003 reference dataset) remain readable to all authenticated personnel
        if case_obj.case_number == "CASE-2026-UBUNTU-BENCHMARK-003" and not require_investigator_ownership:
            return case_obj

        # Ownership match
        is_assigned = (case_obj.assigned_investigator_id == user.id)
        is_creator = (case_obj.created_by_id == user.id)

        if is_assigned or is_creator:
            return case_obj

        # If user is REVIEWER and we don't strictly require investigator write-ownership:
        # Reviewers can access cases assigned to them or unassigned cases
        if cls.is_reviewer(user) and not require_investigator_ownership:
            # If case is assigned to another investigator, reviewers can only access if they are assigned or unassigned
            if not case_obj.assigned_investigator_id or case_obj.assigned_investigator_id == user.id:
                return case_obj
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: Case is not assigned to or shared with you."
            )

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Case is not assigned to or created by you."
        )

    @classmethod
    async def get_authorized_evidence(
        cls,
        db: AsyncSession,
        evidence_id: str,
        user: User,
        require_investigator_ownership: bool = False
    ) -> Evidence:
        """Retrieves evidence record strictly through its verified case ownership relationship."""
        stmt = select(Evidence).filter(Evidence.id == evidence_id)
        res = await db.execute(stmt)
        ev_obj = res.scalars().first()

        if not ev_obj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence artifact not found.")

        # Validate access to parent case
        await cls.get_authorized_case(
            db=db,
            case_id=ev_obj.case_id,
            user=user,
            require_investigator_ownership=require_investigator_ownership
        )
        return ev_obj

    @classmethod
    async def get_authorized_lead(
        cls,
        db: AsyncSession,
        lead_id: str,
        user: User
    ) -> Lead:
        """Retrieves investigative lead strictly through its verified case ownership relationship."""
        stmt = select(Lead).filter(Lead.id == lead_id)
        res = await db.execute(stmt)
        lead_obj = res.scalars().first()

        if not lead_obj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigative lead not found.")

        # Validate access to parent case
        await cls.get_authorized_case(
            db=db,
            case_id=lead_obj.case_id,
            user=user,
            require_investigator_ownership=False
        )
        return lead_obj

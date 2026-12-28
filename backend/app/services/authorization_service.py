from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.models.case import Case
from app.models.evidence import Evidence
from app.models.lead import Lead
from app.models.user import User, UserRole

BENCHMARK_CASE_NUMBERS = {
    "CASE-2026-UBUNTU-BENCHMARK-003",
    "CASE-2004-NIST-SCHARDT-004",
}
BENCHMARK_CASE_IDS = {
    "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a",
    "3cafbc82-f6b0-4979-a81f-1626a62ee076",
}

class AuthorizationService:
    """Enforces strict case-level ownership and role-based permissions to defeat IDOR."""

    @staticmethod
    def is_benchmark_case(case_obj: Case) -> bool:
        return (
            case_obj.case_number in BENCHMARK_CASE_NUMBERS
            or str(case_obj.id) in BENCHMARK_CASE_IDS
        )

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
        - ADMIN has universal oversight on all cases (including benchmark writes).
        - Official benchmark cases (Case 003 / Case 004): shared read access for all
          authenticated users; write access (require_investigator_ownership=True) is
          restricted to ADMIN or explicitly assigned/creator owner — NEVER granted just
          because assigned_investigator_id / created_by_id are NULL.
        - Non-benchmark unassigned legacy cases: read-only for authenticated users;
          writes require ADMIN or explicit owner.
        Raises 404 NOT FOUND if case doesn't exist, or 403 FORBIDDEN if unauthorized.
        """
        stmt = select(Case).filter(Case.id == case_id)
        res = await db.execute(stmt)
        case_obj = res.scalars().first()

        if not case_obj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

        # ADMIN has universal access
        if cls.is_admin(user):
            return case_obj

        is_assigned = (case_obj.assigned_investigator_id == user.id)
        is_creator = (case_obj.created_by_id == user.id)
        is_benchmark = cls.is_benchmark_case(case_obj)

        # Official benchmark cases: shared read, protected write
        if is_benchmark:
            if not require_investigator_ownership:
                return case_obj
            if is_assigned or is_creator:
                return case_obj
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: Official benchmark cases are read-only; administrator or explicit owner authorization required for modifications."
            )

        # Non-benchmark ownership match
        if is_assigned or is_creator:
            return case_obj

        # Legacy unassigned non-benchmark cases: read-only allowed; writes denied
        if not case_obj.assigned_investigator_id and not case_obj.created_by_id:
            if not require_investigator_ownership:
                return case_obj
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: Unassigned legacy cases are read-only; administrator or explicit owner authorization required for modifications."
            )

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

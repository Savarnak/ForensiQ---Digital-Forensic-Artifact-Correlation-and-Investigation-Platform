from typing import Optional
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.config import settings
from app.core.database import get_db
from app.core.jwt import JWTService
from app.models.user import User

# Optional oauth2 scheme so endpoints can extract Bearer from Authorization header OR cookie
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

async def get_token_from_request(
    request: Request,
    bearer_token: Optional[str] = Depends(oauth2_scheme)
) -> Optional[str]:
    """Extracts access token from Authorization header or HTTP-only cookie."""
    if bearer_token:
        return bearer_token
    cookie_token = request.cookies.get("forensiq_access_token")
    if cookie_token:
        return cookie_token
    return None

async def get_current_user(
    request: Request,
    token: Optional[str] = Depends(get_token_from_request),
    db: AsyncSession = Depends(get_db)
) -> User:
    """
    Extracts and cryptographically validates JWT token, retrieving the authenticated User.
    Raises 401 UNAUTHORIZED if token is missing, invalid, expired, or user not found.
    """
    if not token:
        # Check if running in automated test suite with mock header (strictly prohibited in production)
        if not settings.is_production():
            test_user_id = request.headers.get("X-Test-User-Id")
            if test_user_id:
                stmt = select(User).filter(User.id == test_user_id)
                result = await db.execute(stmt)
                t_user = result.scalars().first()
                if t_user:
                    if not t_user.is_active:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="Inactive investigator account. Please contact an administrator."
                        )
                    return t_user

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please provide a valid Bearer token or session cookie.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    payload = JWTService.decode_access_token(token)
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload: subject claim missing.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    stmt = select(User).filter(User.id == user_id)
    result = await db.execute(stmt)
    user = result.scalars().first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account associated with this token no longer exists.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive investigator account. Please contact an administrator."
        )

    return user

async def get_current_active_user(
    current_user: User = Depends(get_current_user)
) -> User:
    """Ensures that the authenticated user account is active."""
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive investigator account. Please contact an administrator."
        )
    return current_user

def require_roles(*allowed_roles):
    """Factory dependency to enforce specific UserRole permissions."""
    async def role_checker(current_user: User = Depends(get_current_active_user)) -> User:
        user_role = current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role)
        allowed_str = [r.value if hasattr(r, "value") else str(r) for r in allowed_roles]
        if user_role not in allowed_str:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: Requires one of [{', '.join(allowed_str)}] roles."
            )
        return current_user
    return role_checker

require_admin = require_roles("ADMIN")
require_reviewer_or_admin = require_roles("REVIEWER", "ADMIN")

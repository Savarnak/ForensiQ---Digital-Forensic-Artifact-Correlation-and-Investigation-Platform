from fastapi import APIRouter, Depends, HTTPException, status, Response, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from datetime import timedelta
from typing import List, Optional
import uuid

from app.core.database import get_db
from app.core.config import settings
from app.core.security import PasswordSecurity
from app.core.jwt import JWTService
from app.core.auth import get_current_active_user, require_admin, get_token_from_request
from app.core.rate_limiter import check_rate_limit
from app.models.user import User, UserRole
from app.schemas.auth import (
    UserRegisterRequest,
    AdminUserCreateRequest,
    UserLoginRequest,
    UserResponse,
    TokenResponse
)

router = APIRouter(prefix="/auth", tags=["User Authentication & Identity"])


def _get_auth_cookie_kwargs() -> dict:
    """
    Returns HTTP-only session cookie attributes for login and matching logout deletion.
    Production deployments span separate origins (github.io -> onrender.com), requiring
    SameSite=None and Secure=True so browsers include cookies on credentialed requests.
    """
    is_prod = settings.is_production()
    return {
        "httponly": True,
        "samesite": "none" if is_prod else "lax",
        "secure": is_prod,
        "path": "/",
    }

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register_user(
    request: Request,
    payload: UserRegisterRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Registers a new investigator account with secure Argon2id password hashing.
    Enforces password complexity and unique username and email constraints.
    Public registration strictly assigns INVESTIGATOR role to prevent privilege escalation.
    """
    check_rate_limit(request, scope="auth:register", max_requests=10, window_seconds=60)
    # 1. Validate password strength
    pwd_err = PasswordSecurity.validate_password_strength(payload.password)
    if pwd_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pwd_err)

    # 2. Check for duplicate username
    stmt_user = select(User).filter(User.username == payload.username)
    res_user = await db.execute(stmt_user)
    if res_user.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this username already exists."
        )

    # 3. Check for duplicate email
    stmt_email = select(User).filter(User.email == payload.email)
    res_email = await db.execute(stmt_email)
    if res_email.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this email address already exists."
        )

    # 4. Hash password with Argon2id
    hashed_pwd = PasswordSecurity.hash_password(payload.password)

    # 5. Create user - PUBLIC REGISTRATION ALWAYS ASSIGNS INVESTIGATOR
    new_user = User(
        id=str(uuid.uuid4()),
        username=payload.username,
        email=payload.email,
        hashed_password=hashed_pwd,
        role=UserRole.INVESTIGATOR,
        is_active=True
    )
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)

    return new_user

@router.post("/admin/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def admin_create_user(
    payload: AdminUserCreateRequest,
    admin_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db)
):
    """
    Administrator-only user creation endpoint.
    Permits assigning ADMIN, REVIEWER, or INVESTIGATOR roles.
    """
    # 1. Validate password strength
    pwd_err = PasswordSecurity.validate_password_strength(payload.password)
    if pwd_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pwd_err)

    # 2. Check for duplicate username
    stmt_user = select(User).filter(User.username == payload.username)
    res_user = await db.execute(stmt_user)
    if res_user.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this username already exists."
        )

    # 3. Check for duplicate email
    stmt_email = select(User).filter(User.email == payload.email)
    res_email = await db.execute(stmt_email)
    if res_email.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this email address already exists."
        )

    # 4. Hash password with Argon2id
    hashed_pwd = PasswordSecurity.hash_password(payload.password)

    # 5. Create user with assigned role
    new_user = User(
        id=str(uuid.uuid4()),
        username=payload.username,
        email=payload.email,
        hashed_password=hashed_pwd,
        role=payload.role,
        is_active=True
    )
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)

    return new_user

@router.get("/admin/users", response_model=List[UserResponse])
async def admin_list_users(
    admin_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db)
):
    """Administrator-only endpoint to list all system users."""
    res = await db.execute(select(User).order_by(User.created_at.desc()))
    return res.scalars().all()

@router.put("/admin/users/{target_user_id}/role", response_model=UserResponse)
async def admin_update_user_role(
    target_user_id: str,
    new_role: UserRole,
    admin_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db)
):
    """Administrator-only endpoint to assign or revoke user roles."""
    stmt = select(User).filter(User.id == target_user_id)
    res = await db.execute(stmt)
    target_user = res.scalars().first()
    if not target_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target user not found.")

    target_user.role = new_role
    await db.commit()
    await db.refresh(target_user)
    return target_user

@router.post("/login", response_model=TokenResponse)
async def login_user(
    request: Request,
    payload: UserLoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_db)
):
    """
    Authenticates user credentials, sets an HTTP-only secure cookie, and returns a short-lived JWT.
    Rate limited to 15 attempts per minute per IP.
    """
    check_rate_limit(request, scope="auth:login", max_requests=15, window_seconds=60)
    # Look up by username or email
    stmt = select(User).filter((User.username == payload.username) | (User.email == payload.username))
    result = await db.execute(stmt)
    user = result.scalars().first()

    # Constant-time-safe verification check
    if not user or not PasswordSecurity.verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated. Contact an administrator."
        )

    # Generate JWT
    expires_delta = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    token = JWTService.create_access_token(
        subject=user.id,
        claims={"username": user.username, "role": user.role.value if hasattr(user.role, "value") else str(user.role)},
        expires_delta=expires_delta
    )

    # Set HTTP-only cookie for secure browser access (cross-site safe in production)
    response.set_cookie(
        key="forensiq_access_token",
        value=token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        **_get_auth_cookie_kwargs()
    )

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserResponse.model_validate(user)
    )

@router.get("/me", response_model=UserResponse)
async def get_current_user_profile(
    current_user: User = Depends(get_current_active_user)
):
    """Returns profile information for the authenticated active user."""
    return current_user

@router.post("/logout")
async def logout_user(
    response: Response,
    token: Optional[str] = Depends(get_token_from_request)
):
    """
    Clears the HTTP-only authentication session cookie and revokes the active JWT.
    """
    if token:
        JWTService.revoke_token(token)

    response.delete_cookie(
        key="forensiq_access_token",
        **_get_auth_cookie_kwargs()
    )
    return {"message": "Successfully logged out. Session revoked."}

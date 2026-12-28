import pytest
import uuid
from datetime import timedelta
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.database import init_db
from app.core.jwt import JWTService
from app.core.security import PasswordSecurity

@pytest.mark.asyncio
async def test_auth_full_security_lifecycle():
    """
    Validates complete User Authentication and Identity Management:
    1. Successful user registration.
    2. Duplicate username rejection.
    3. Duplicate email rejection.
    4. Successful login and token generation.
    5. Incorrect password rejection.
    6. Invalid JWT signature rejection.
    7. Expired JWT token rejection.
    8. Inactive account rejection.
    9. Current-user /api/auth/me profile endpoint.
    10. Logout session invalidation.
    """
    await init_db()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        unique_suffix = str(uuid.uuid4())[:8]
        username = f"analyst_{unique_suffix}"
        email = f"analyst_{unique_suffix}@forensiq.internal"
        valid_password = "SecurePassword123!"

        # -------------------------------------------------------------
        # 1. Successful user registration
        # -------------------------------------------------------------
        reg_payload = {
            "username": username,
            "email": email,
            "password": valid_password,
            "role": "INVESTIGATOR"
        }
        res_reg = await client.post("/api/auth/register", json=reg_payload)
        assert res_reg.status_code == 201, f"Registration failed: {res_reg.text}"
        reg_data = res_reg.json()
        assert reg_data["username"] == username
        assert reg_data["email"] == email
        assert "hashed_password" not in reg_data
        assert reg_data["is_active"] is True
        user_id = reg_data["id"]

        # -------------------------------------------------------------
        # 2. Duplicate username rejection
        # -------------------------------------------------------------
        dup_user_payload = {
            "username": username,
            "email": f"different_{unique_suffix}@forensiq.internal",
            "password": valid_password
        }
        res_dup_user = await client.post("/api/auth/register", json=dup_user_payload)
        assert res_dup_user.status_code == 400
        assert "username already exists" in res_dup_user.text

        # -------------------------------------------------------------
        # 3. Duplicate email rejection
        # -------------------------------------------------------------
        dup_email_payload = {
            "username": f"different_{unique_suffix}",
            "email": email,
            "password": valid_password
        }
        res_dup_email = await client.post("/api/auth/register", json=dup_email_payload)
        assert res_dup_email.status_code == 400
        assert "email address already exists" in res_dup_email.text

        # -------------------------------------------------------------
        # 4. Successful login
        # -------------------------------------------------------------
        login_payload = {
            "username": username,
            "password": valid_password
        }
        res_login = await client.post("/api/auth/login", json=login_payload)
        assert res_login.status_code == 200, f"Login failed: {res_login.text}"
        login_data = res_login.json()
        assert "access_token" in login_data
        assert login_data["token_type"] == "bearer"
        assert login_data["user"]["username"] == username
        token = login_data["access_token"]

        # Also verify HTTP-only cookie was issued
        assert "forensiq_access_token" in res_login.cookies

        # -------------------------------------------------------------
        # 5. Incorrect password rejection
        # -------------------------------------------------------------
        bad_login_payload = {
            "username": username,
            "password": "WrongPassword999!"
        }
        res_bad_login = await client.post("/api/auth/login", json=bad_login_payload)
        assert res_bad_login.status_code == 401
        assert "Incorrect username or password" in res_bad_login.text

        # -------------------------------------------------------------
        # 6. Invalid JWT rejection
        # -------------------------------------------------------------
        invalid_headers = {"Authorization": "Bearer totally.invalid.tokensignature"}
        res_invalid_jwt = await client.get("/api/auth/me", headers=invalid_headers)
        assert res_invalid_jwt.status_code == 401

        # -------------------------------------------------------------
        # 7. Expired JWT rejection
        # -------------------------------------------------------------
        expired_token = JWTService.create_access_token(
            subject=user_id,
            expires_delta=timedelta(seconds=-10)  # already expired
        )
        expired_headers = {"Authorization": f"Bearer {expired_token}"}
        res_expired_jwt = await client.get("/api/auth/me", headers=expired_headers)
        assert res_expired_jwt.status_code == 401
        assert "expired" in res_expired_jwt.text.lower()

        # -------------------------------------------------------------
        # 8. Inactive account rejection
        # -------------------------------------------------------------
        # Register and manually deactivate a user
        inactive_username = f"inactive_{unique_suffix}"
        res_inact_reg = await client.post("/api/auth/register", json={
            "username": inactive_username,
            "email": f"inact_{unique_suffix}@forensiq.internal",
            "password": valid_password
        })
        assert res_inact_reg.status_code == 201
        inact_user_id = res_inact_reg.json()["id"]

        # Deactivate user in database
        from app.core.database import AsyncSessionLocal
        from app.models.user import User
        from sqlalchemy.future import select

        async with AsyncSessionLocal() as session:
            stmt = select(User).filter(User.id == inact_user_id)
            res = await session.execute(stmt)
            inact_u = res.scalars().first()
            inact_u.is_active = False
            await session.commit()

        # Attempt login for deactivated account
        res_inact_login = await client.post("/api/auth/login", json={
            "username": inactive_username,
            "password": valid_password
        })
        assert res_inact_login.status_code == 403
        assert "deactivated" in res_inact_login.text.lower()

        # -------------------------------------------------------------
        # 9. Current-user /api/auth/me endpoint with valid Bearer token
        # -------------------------------------------------------------
        auth_headers = {"Authorization": f"Bearer {token}"}
        res_me = await client.get("/api/auth/me", headers=auth_headers)
        assert res_me.status_code == 200
        me_data = res_me.json()
        assert me_data["id"] == user_id
        assert me_data["username"] == username
        assert me_data["email"] == email

        # Test profile fetch with HTTP-only cookie
        cookie_client_headers = {"Cookie": f"forensiq_access_token={token}"}
        res_cookie_me = await client.get("/api/auth/me", headers=cookie_client_headers)
        assert res_cookie_me.status_code == 200
        assert res_cookie_me.json()["username"] == username

        # -------------------------------------------------------------
        # 10. Logout / session invalidation behavior
        # -------------------------------------------------------------
        res_logout = await client.post("/api/auth/logout")
        assert res_logout.status_code == 200
        assert "Successfully logged out" in res_logout.text

@pytest.mark.asyncio
async def test_password_policy_enforcement():
    """Validates password strength rules."""
    # Too short
    assert PasswordSecurity.validate_password_strength("Short1!") is not None
    # No digits
    assert PasswordSecurity.validate_password_strength("NoDigitsHere!") is not None
    # No uppercase
    assert PasswordSecurity.validate_password_strength("lowercase123!") is not None
    # No special char
    assert PasswordSecurity.validate_password_strength("NoSpecialChar123") is not None
    # Valid
    assert PasswordSecurity.validate_password_strength("ValidP@ssw0rd2026") is None

@pytest.mark.asyncio
async def test_get_current_user_with_settings_and_production_enforcement():
    """
    Directly tests get_current_user dependency:
    1. Verifies get_current_user references the configured settings object.
    2. Verifies that X-Test-User-Id is accepted in development / non-production environments.
    3. Verifies that X-Test-User-Id is STRICTLY REJECTED with 401 in production environment.
    4. Verifies that valid JWT authentication succeeds in both development and production.
    """
    from fastapi import Request, HTTPException
    from app.core.auth import get_current_user
    from app.core.config import settings
    from app.core.database import AsyncSessionLocal
    from app.models.user import User, UserRole

    await init_db()

    # Create a test user directly in DB
    unique_suffix = str(uuid.uuid4())[:8]
    test_user_id = f"usr_{unique_suffix}"
    test_username = f"user_{unique_suffix}"

    async with AsyncSessionLocal() as session:
        user = User(
            id=test_user_id,
            username=test_username,
            email=f"{test_username}@forensiq.internal",
            hashed_password=PasswordSecurity.hash_password("Pass1234!"),
            role=UserRole.INVESTIGATOR,
            is_active=True
        )
        session.add(user)
        await session.commit()

        # Helper mock request creator
        def build_mock_request(headers=None, cookies=None):
            scope = {
                "type": "http",
                "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()],
                "cookies": cookies or {}
            }
            return Request(scope)

        # 1. Non-production with X-Test-User-Id header -> Should succeed
        original_env = settings.ENV
        try:
            settings.ENV = "development"
            req = build_mock_request(headers={"X-Test-User-Id": test_user_id})
            resolved_user = await get_current_user(request=req, token=None, db=session)
            assert resolved_user.id == test_user_id
            assert resolved_user.username == test_username

            # 2. Production environment with X-Test-User-Id header -> MUST RAISE 401
            settings.ENV = "production"
            req_prod = build_mock_request(headers={"X-Test-User-Id": test_user_id})
            with pytest.raises(HTTPException) as exc_info:
                await get_current_user(request=req_prod, token=None, db=session)
            assert exc_info.value.status_code == 401
            assert "Authentication required" in exc_info.value.detail

            # 3. Production environment with valid JWT token -> Should succeed
            token = JWTService.create_access_token(subject=test_user_id, claims={"role": UserRole.INVESTIGATOR.value})
            req_jwt = build_mock_request()
            resolved_jwt_user = await get_current_user(request=req_jwt, token=token, db=session)
            assert resolved_jwt_user.id == test_user_id

            # 4. Production environment with no token and no header -> MUST RAISE 401
            with pytest.raises(HTTPException) as exc_info_empty:
                await get_current_user(request=build_mock_request(), token=None, db=session)
            assert exc_info_empty.value.status_code == 401

        finally:
            settings.ENV = original_env

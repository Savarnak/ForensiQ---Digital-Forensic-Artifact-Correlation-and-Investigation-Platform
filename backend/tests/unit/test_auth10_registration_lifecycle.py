"""
AUTH.10 — Isolated regression tests for registration persistence, logout,
subsequent re-login, username validation, password policy, and private case RBAC.
"""
from __future__ import annotations

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, get_db
from app.core.security import PasswordSecurity
from app.main import app
from app.models.case import Case, CaseStatus
from app.models.user import User, UserRole


@pytest.mark.asyncio
async def test_register_logout_relogin_and_private_case_isolation():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with SessionLocal() as db:
        owner = User(
            id="auth10-owner",
            username="owner_inv",
            email="owner_inv@local.invalid",
            hashed_password=PasswordSecurity.hash_password("OwnerPass!2026"),
            role=UserRole.INVESTIGATOR,
        )
        private_case = Case(
            id="auth10-private-case",
            case_number="CASE-PRIVATE-AUTH10",
            title="Owner Private Case",
            description="Private",
            status=CaseStatus.ACTIVE,
            created_by_id=owner.id,
            assigned_investigator_id=owner.id,
        )
        db.add_all([owner, private_case])
        await db.commit()

    async def override_get_db():
        async with SessionLocal() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as ac:
            # 1. Username with spaces rejected with 422
            r_space = await ac.post(
                "/api/auth/register",
                json={"username": "Test Investigator", "email": "sp@example.com", "password": "TestInvestigator@2026"},
            )
            assert r_space.status_code == 422

            # 2. Password missing lowercase rejected with 400
            r_nolower = await ac.post(
                "/api/auth/register",
                json={"username": "valid_user_1", "email": "nl@example.com", "password": "PASSWORD!2026"},
            )
            assert r_nolower.status_code == 400

            # 3. Valid registration persists INVESTIGATOR even if ADMIN requested
            r_reg = await ac.post(
                "/api/auth/register",
                json={
                    "username": "test_investigator_2026",
                    "email": "testinvestigator@example.com",
                    "password": "TestInvestigator@2026",
                    "role": "ADMIN",
                },
            )
            assert r_reg.status_code == 201
            assert r_reg.json()["role"] == "INVESTIGATOR"

            # 4. Duplicate registration rejected with 400
            r_dup = await ac.post(
                "/api/auth/register",
                json={"username": "test_investigator_2026", "email": "other@example.com", "password": "TestInvestigator@2026"},
            )
            assert r_dup.status_code == 400

            # 5. Auto-login succeeds and sees ZERO private cases owned by owner_inv
            r_login1 = await ac.post(
                "/api/auth/login",
                json={"username": "test_investigator_2026", "password": "TestInvestigator@2026"},
            )
            assert r_login1.status_code == 200
            tok1 = r_login1.json()["access_token"]
            h1 = {"Authorization": f"Bearer {tok1}"}
            r_cases = await ac.get("/api/cases", headers=h1)
            assert r_cases.status_code == 200
            assert r_cases.json() == []
            r_deny = await ac.get("/api/cases/auth10-private-case", headers=h1)
            assert r_deny.status_code == 403

            # 6. Logout revokes token without deleting persisted user
            r_out = await ac.post("/api/auth/logout", headers=h1)
            assert r_out.status_code == 200

            # 7. Subsequent re-login succeeds with HTTP 200
            r_login2 = await ac.post(
                "/api/auth/login",
                json={"username": "test_investigator_2026", "password": "TestInvestigator@2026"},
            )
            assert r_login2.status_code == 200

            # 8. Existing seeded investigator still logs in and sees their private case
            r_owner = await ac.post(
                "/api/auth/login",
                json={"username": "owner_inv", "password": "OwnerPass!2026"},
            )
            assert r_owner.status_code == 200
            owner_cases = await ac.get("/api/cases", headers={"Authorization": f"Bearer {r_owner.json()['access_token']}"})
            assert owner_cases.status_code == 200
            assert len(owner_cases.json()) == 1
    finally:
        app.dependency_overrides.pop(get_db, None)
        await engine.dispose()

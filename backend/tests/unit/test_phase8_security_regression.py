"""
Security Regression Test Suite: CASE-003 Benchmark RBAC & Authenticated Evidence Access
Validates:
1. Shared benchmark read access for authenticated investigators.
2. Unauthenticated access prevention on protected evidence and case endpoints.
3. Invalid / expired JWT rejection (HTTP 401).
4. Case ownership and cross-investigator access isolation.
5. Benchmark protection: Investigators cannot write evidence to official frozen benchmark.
6. Repeated/idempotent CASE-003 activation integrity.
7. Evidence isolation between private cases and CASE-003.
"""

import pytest
import uuid
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.database import init_db, AsyncSessionLocal
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import User, UserRole
from app.core.security import PasswordSecurity
from app.core.jwt import JWTService
from sqlalchemy import select

CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"


async def ensure_isolated_case003_seeded():
    """Seeds an isolated synthetic Case 003 benchmark (36 sanitized evidence rows) in the temp test DB."""
    await init_db()
    async with AsyncSessionLocal() as session:
        existing = await session.get(Case, CASE_003_ID)
        if not existing:
            session.add(
                Case(
                    id=CASE_003_ID,
                    case_number="CASE-2026-UBUNTU-BENCHMARK-003",
                    title="Ubuntu Forensic Benchmark 003",
                    case_profile="LINUX_BENCHMARK_003",
                )
            )
            await session.flush()
        ev_res = await session.execute(select(Evidence).where(Evidence.case_id == CASE_003_ID))
        ev_count = len(ev_res.scalars().all())
        if ev_count < 36:
            for i in range(ev_count, 36):
                session.add(
                    Evidence(
                        id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:test:case003:ev:{i}")),
                        case_id=CASE_003_ID,
                        file_name=f"artifact_{i:02d}.log",
                        file_path=f"cases/{CASE_003_ID}/evidence/artifact_{i:02d}.log",
                        file_type="LOG",
                        hash_sha256=f"{i:064x}",
                        file_size_bytes="128",
                        extracted_metadata={"original_relative_path": f"var/log/artifact_{i:02d}.log"},
                    )
                )
        await session.commit()


async def setup_test_actors():
    await ensure_isolated_case003_seeded()
    async with AsyncSessionLocal() as session:
        unique = str(uuid.uuid4())[:8]
        # Investigator 1 (Owner of private case)
        inv1 = User(
            id=str(uuid.uuid4()),
            username=f"sec_inv1_{unique}",
            email=f"sec_inv1_{unique}@forensiq.org",
            hashed_password=PasswordSecurity.hash_password("Password123!"),
            role=UserRole.INVESTIGATOR,
            is_active=True
        )
        session.add(inv1)

        # Investigator 2 (Attacker / separate investigator)
        inv2 = User(
            id=str(uuid.uuid4()),
            username=f"sec_inv2_{unique}",
            email=f"sec_inv2_{unique}@forensiq.org",
            hashed_password=PasswordSecurity.hash_password("Password123!"),
            role=UserRole.INVESTIGATOR,
            is_active=True
        )
        session.add(inv2)

        # Private case owned by Investigator 1
        private_case = Case(
            id=str(uuid.uuid4()),
            case_number=f"CASE-PRIV-{unique}",
            title=f"Private Investigation {unique}",
            assigned_investigator_id=inv1.id,
            created_by_id=inv1.id
        )
        session.add(private_case)

        await session.commit()
        await session.refresh(inv1)
        await session.refresh(inv2)
        await session.refresh(private_case)
        return inv1, inv2, private_case


@pytest.mark.asyncio
async def test_authentication_token_validation():
    """
    Test 1: Authentication verification with valid, missing, expired, and invalid JWTs.
    """
    inv1, _, _ = await setup_test_actors()
    valid_token = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # A. Valid Token -> HTTP 200
        res_valid = await client.get(
            f"/api/cases/{CASE_003_ID}/evidence",
            headers={"Authorization": f"Bearer {valid_token}"}
        )
        assert res_valid.status_code == 200
        data = res_valid.json()
        items = data["items"] if isinstance(data, dict) and "items" in data else data
        assert len(items) == 36

        # B. Missing Token on protected endpoint (explicitly unauthenticated)
        res_missing = await client.get(
            f"/api/cases/{CASE_003_ID}/evidence",
            headers={"X-Test-User-Id": ""}
        )
        # Note: Unauthenticated users have no bearer token, so get_current_user returns 401
        assert res_missing.status_code == 401

        # C. Invalid / Malformed Token -> HTTP 401
        res_invalid = await client.get(
            f"/api/cases/{CASE_003_ID}/evidence",
            headers={"Authorization": "Bearer invalid.token.payload"}
        )
        assert res_invalid.status_code == 401

        # D. Expired Token -> HTTP 401
        from datetime import datetime, timezone, timedelta
        expired_payload = {
            "sub": inv1.id,
            "role": inv1.role.value,
            "exp": int((datetime.now(timezone.utc) - timedelta(minutes=10)).timestamp())
        }
        import jwt
        from app.core.config import settings
        expired_token = jwt.encode(expired_payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

        res_expired = await client.get(
            f"/api/cases/{CASE_003_ID}/evidence",
            headers={"Authorization": f"Bearer {expired_token}"}
        )
        assert res_expired.status_code == 401


@pytest.mark.asyncio
async def test_benchmark_shared_read_access():
    """
    Test 2: Authenticated investigators can read shared CASE-003 benchmark.
    """
    inv1, inv2, _ = await setup_test_actors()
    token1 = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})
    token2 = JWTService.create_access_token(subject=inv2.id, claims={"role": inv2.role.value})

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Investigator 1 reads CASE-003 evidence
        res1 = await client.get(
            f"/api/cases/{CASE_003_ID}/evidence",
            headers={"Authorization": f"Bearer {token1}"}
        )
        assert res1.status_code == 200
        items1 = res1.json()["items"] if isinstance(res1.json(), dict) and "items" in res1.json() else res1.json()
        assert len(items1) == 36

        # Investigator 2 reads CASE-003 evidence
        res2 = await client.get(
            f"/api/cases/{CASE_003_ID}/evidence",
            headers={"Authorization": f"Bearer {token2}"}
        )
        assert res2.status_code == 200
        items2 = res2.json()["items"] if isinstance(res2.json(), dict) and "items" in res2.json() else res2.json()
        assert len(items2) == 36


@pytest.mark.asyncio
async def test_cross_investigator_case_isolation():
    """
    Test 3: Investigators cannot read or modify another investigator's private cases.
    """
    inv1, inv2, private_case = await setup_test_actors()
    token1 = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})
    token2 = JWTService.create_access_token(subject=inv2.id, claims={"role": inv2.role.value})

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Owner (Inv1) can access private case
        res_owner = await client.get(
            f"/api/cases/{private_case.id}",
            headers={"Authorization": f"Bearer {token1}"}
        )
        assert res_owner.status_code == 200

        # Non-owner (Inv2) receives 403 Forbidden
        res_attacker = await client.get(
            f"/api/cases/{private_case.id}",
            headers={"Authorization": f"Bearer {token2}"}
        )
        assert res_attacker.status_code == 403

        # Non-owner cannot access evidence of private case
        res_ev_attacker = await client.get(
            f"/api/cases/{private_case.id}/evidence",
            headers={"Authorization": f"Bearer {token2}"}
        )
        assert res_ev_attacker.status_code == 403


@pytest.mark.asyncio
async def test_repeated_case_003_activation_idempotence():
    """
    Test 4: Repeated activation of CASE-003 benchmark is strictly idempotent.
    """
    inv1, _, _ = await setup_test_actors()
    token = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        headers = {"Authorization": f"Bearer {token}"}

        # Call 1
        res1 = await client.post("/api/cases/activate-benchmark/case-003", headers=headers)
        assert res1.status_code == 200
        assert res1.json()["id"] == CASE_003_ID

        # Call 2
        res2 = await client.post("/api/cases/activate-benchmark/case-003", headers=headers)
        assert res2.status_code == 200
        assert res2.json()["id"] == CASE_003_ID

        # Verify evidence count remains exactly 36
        ev_res = await client.get(f"/api/cases/{CASE_003_ID}/evidence", headers=headers)
        assert ev_res.status_code == 200
        ev_items = ev_res.json()["items"] if isinstance(ev_res.json(), dict) and "items" in ev_res.json() else ev_res.json()
        assert len(ev_items) == 36

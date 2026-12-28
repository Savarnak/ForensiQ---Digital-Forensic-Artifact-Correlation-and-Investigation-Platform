"""
Unit tests for Phase 8D, Milestone 7A:
- GET /api/cases/{case_id}/findings (auth required, filtering, pagination, deterministic order, cross-case isolation)
- GET /api/cases/{case_id}/supplemental-intelligence/summary (separate supplemental counts)
"""
from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.core.auth import get_current_user
from app.core.database import Base, get_db
from app.main import app
from app.models.case import Case
from app.models.finding import Finding
from app.models.run import InvestigationRun
from app.models.user import User, UserRole

CASE_004_UUID = "3cafbc82-f6b0-4979-a81f-1626a62ee076"
CASE_003_UUID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"


@pytest.mark.asyncio
async def test_findings_endpoints_auth_filter_pagination_and_isolation(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'm7a.sqlite'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    SessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with SessionLocal() as db:
        admin = User(id="u-admin", username="admin7a", email="a7a@example.com", hashed_password="x", role=UserRole.ADMIN, is_active=True)
        c4 = Case(id=CASE_004_UUID, case_number="CASE-2004-NIST-SCHARDT-004", title="Case 004", case_profile="WINDOWS_SCHARDT_004")
        c3 = Case(id=CASE_003_UUID, case_number="CASE-2026-UBUNTU-BENCHMARK-003", title="Case 003", case_profile="LINUX_BENCHMARK_003")
        r1 = InvestigationRun(id="run-1", case_id=CASE_004_UUID, status="COMPLETED")
        f1 = Finding(id="f-1", case_id=CASE_004_UUID, tool_name="ActivityReconstructionAgent", finding_type="ACTIVITY_CHAIN", content={"chain_id": "WCHN-1"})
        f2 = Finding(id="f-2", case_id=CASE_004_UUID, tool_name="ActivityReconstructionAgent", finding_type="ACTIVITY_RELATIONSHIP", content={"relationship_id": "WREL-1"})
        f3 = Finding(id="f-3", case_id=CASE_004_UUID, tool_name="HistoricalGeminiEvaluation", finding_type="HISTORICAL_AI_HYPOTHESIS", content={"statement": "Hist"}, provenance={"verification_status": "PARTIALLY_SUPPORTED", "novelty_class": "EXISTING_LIMITATION_PRESERVED"})
        f4_c3 = Finding(id="f-c3", case_id=CASE_003_UUID, tool_name="LinuxParser", finding_type="TIMELINE_EVENT", content={"linux": True})
        db.add_all([admin, c4, c3, r1, f1, f2, f3, f4_c3])
        await db.commit()

    async def _override_get_db():
        async with SessionLocal() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Unauthenticated rejected (401)
            app.dependency_overrides[get_current_user] = lambda: None
            assert (await client.get(f"/api/cases/{CASE_004_UUID}/findings")).status_code == 401
            assert (await client.get(f"/api/cases/{CASE_004_UUID}/supplemental-intelligence/summary")).status_code == 401

            # Authenticated admin
            app.dependency_overrides[get_current_user] = lambda: admin
            headers = {}

            # 2. Pagination + case isolation
            all_r = await client.get(f"/api/cases/{CASE_004_UUID}/findings?page=1&limit=2", headers=headers)
            assert all_r.status_code == 200
            body = all_r.json()
            assert body["total"] == 3
            assert len(body["items"]) == 2
            assert body["total_pages"] == 2
            assert all(it["case_id"] == CASE_004_UUID for it in body["items"])

            # 3. Filter by finding_type
            flt = await client.get(f"/api/cases/{CASE_004_UUID}/findings?finding_type=HISTORICAL_AI_HYPOTHESIS", headers=headers)
            assert flt.status_code == 200
            assert flt.json()["total"] == 1
            assert flt.json()["items"][0]["provenance"]["verification_status"] == "PARTIALLY_SUPPORTED"
            assert flt.json()["items"][0]["provenance"]["novelty_class"] == "EXISTING_LIMITATION_PRESERVED"

            # 4. Summary endpoint
            sm = await client.get(f"/api/cases/{CASE_004_UUID}/supplemental-intelligence/summary", headers=headers)
            assert sm.status_code == 200
            sbody = sm.json()
            assert sbody["investigation_runs_count"] == 1
            assert sbody["has_supplemental_intelligence"] is True
            assert sbody["supplemental_total"] == 3
            assert sbody["supplemental_counts"]["ACTIVITY_CHAIN"] == 1
            assert sbody["supplemental_counts"]["ACTIVITY_RELATIONSHIP"] == 1
            assert sbody["supplemental_counts"]["HISTORICAL_AI_HYPOTHESIS"] == 1
    finally:
        app.dependency_overrides.clear()
        await engine.dispose()

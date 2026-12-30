import pytest
import uuid
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.database import init_db, AsyncSessionLocal
from app.models.case import Case
from app.models.user import User, UserRole
from app.core.security import PasswordSecurity
from app.core.jwt import JWTService
from sqlalchemy import select

CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"

async def get_or_create_test_users():
    await init_db()
    async with AsyncSessionLocal() as session:
        # Create investigator 1
        stmt1 = select(User).filter(User.username == "phase8_inv1")
        res1 = await session.execute(stmt1)
        inv1 = res1.scalars().first()
        if not inv1:
            inv1 = User(
                id=str(uuid.uuid4()),
                username="phase8_inv1",
                email="phase8_inv1@forensiq.org",
                hashed_password=PasswordSecurity.hash_password("Pass1234!"),
                role=UserRole.INVESTIGATOR,
                is_active=True
            )
            session.add(inv1)

        # Create investigator 2 (for cross-case isolation tests)
        stmt2 = select(User).filter(User.username == "phase8_inv2")
        res2 = await session.execute(stmt2)
        inv2 = res2.scalars().first()
        if not inv2:
            inv2 = User(
                id=str(uuid.uuid4()),
                username="phase8_inv2",
                email="phase8_inv2@forensiq.org",
                hashed_password=PasswordSecurity.hash_password("Pass1234!"),
                role=UserRole.INVESTIGATOR,
                is_active=True
            )
            session.add(inv2)

        await session.commit()
        await session.refresh(inv1)
        await session.refresh(inv2)
        return inv1, inv2

@pytest.mark.asyncio
async def test_case_003_activation_and_idempotence():
    """
    Task 1: Test activating CASE-2026-UBUNTU-BENCHMARK-003.
    Ensures that activation returns the existing case without creating duplicates.
    """
    inv1, _ = await get_or_create_test_users()
    token = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})
    headers = {"Authorization": f"Bearer {token}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Activation call 1
        res1 = await client.post("/api/cases/activate-benchmark/case-003", headers=headers)
        assert res1.status_code == 200, f"Activation failed: {res1.text}"
        data1 = res1.json()
        assert data1["id"] == CASE_003_ID
        assert data1["case_number"] == "CASE-2026-UBUNTU-BENCHMARK-003"

        # Activation call 2 (idempotence verification)
        res2 = await client.post("/api/cases/activate-benchmark/case-003", headers=headers)
        assert res2.status_code == 200
        data2 = res2.json()
        assert data2["id"] == CASE_003_ID

        # Verify in DB that only 1 CASE-003 exists
        async with AsyncSessionLocal() as session:
            stmt = select(Case).filter(Case.case_number == "CASE-2026-UBUNTU-BENCHMARK-003")
            cases = (await session.execute(stmt)).scalars().all()
            assert len(cases) == 1, "Duplicate CASE-003 records were created!"

@pytest.mark.asyncio
async def test_paginated_entities_api():
    """
    Task 2: Test GET /api/cases/{case_id}/entities with pagination, search, and category filtering.
    """
    inv1, _ = await get_or_create_test_users()
    token = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})
    headers = {"Authorization": f"Bearer {token}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Fetch first page with limit=10
        res = await client.get(f"/api/cases/{CASE_003_ID}/entities?page=1&limit=10", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert "items" in data
        assert "total" in data
        assert data["page"] == 1
        assert data["limit"] == 10
        assert len(data["items"]) == 10
        assert data["total"] == 2000
        assert data["total_pages"] == 200

        # 2. Filter by category
        res_cat = await client.get(f"/api/cases/{CASE_003_ID}/entities?page=1&limit=10&category=EVIDENCE", headers=headers)
        assert res_cat.status_code == 200
        data_cat = res_cat.json()
        assert data_cat["total"] == 36
        assert len(data_cat["items"]) == 10
        for item in data_cat["items"]:
            assert item["entity_type"] == "EVIDENCE"

        # 3. Search query
        res_search = await client.get(f"/api/cases/{CASE_003_ID}/entities?page=1&limit=10&search=auth.log", headers=headers)
        assert res_search.status_code == 200
        data_search = res_search.json()
        assert data_search["total"] >= 1
        assert any("auth.log" in it["name"] for it in data_search["items"])

        # 4. Invalid page/limit validation
        res_inv_page = await client.get(f"/api/cases/{CASE_003_ID}/entities?page=0&limit=10", headers=headers)
        assert res_inv_page.status_code == 400

        res_inv_limit = await client.get(f"/api/cases/{CASE_003_ID}/entities?page=1&limit=1000", headers=headers)
        assert res_inv_limit.status_code == 400

@pytest.mark.asyncio
async def test_paginated_relationships_api():
    """
    Task 3: Test GET /api/cases/{case_id}/relationships with pagination, type filtering, and search.
    """
    inv1, _ = await get_or_create_test_users()
    token = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})
    headers = {"Authorization": f"Bearer {token}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Fetch first page with limit=25
        res = await client.get(f"/api/cases/{CASE_003_ID}/relationships?page=1&limit=25", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert "items" in data
        assert "total" in data
        assert data["page"] == 1
        assert data["limit"] == 25
        assert len(data["items"]) == 25
        assert data["total"] == 5000
        assert data["total_pages"] == 200
        assert "source" in data["items"][0]
        assert "target" in data["items"][0]

        # 2. Filter by relationship_type
        res_type = await client.get(f"/api/cases/{CASE_003_ID}/relationships?page=1&limit=25&relationship_type=MENTIONED_IN", headers=headers)
        assert res_type.status_code == 200
        data_type = res_type.json()
        assert data_type["total"] == 250
        for item in data_type["items"]:
            assert item["relationship_type"] == "MENTIONED_IN"

        # 3. Invalid limit validation
        res_bad = await client.get(f"/api/cases/{CASE_003_ID}/relationships?page=1&limit=-5", headers=headers)
        assert res_bad.status_code == 400

@pytest.mark.asyncio
async def test_optimized_orchestrator_results_and_agent_telemetry():
    """
    Task 4 & 5: Test GET /api/orchestrator/results/{case_id} optimization and agent telemetry.
    Ensures that graph nodes/edges are safely sampled and agent telemetry is properly populated.
    """
    inv1, _ = await get_or_create_test_users()
    token = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})
    headers = {"Authorization": f"Bearer {token}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get(f"/api/orchestrator/results/{CASE_003_ID}", headers=headers)
        assert res.status_code == 200, f"Failed: {res.text}"
        data = res.json()
        assert data["status"] == "success"

        # Graph optimization check
        kg = data["correlations"]["knowledge_graph"]
        assert kg["total_entities_in_case"] == 2000
        assert kg["total_relationships_in_case"] == 5000
        assert kg["is_sampled"] is True
        assert len(kg["nodes"]) <= 250
        assert len(kg["edges"]) <= 500

        # Agent telemetry check
        assert "agent_telemetry" in data
        telemetry = data["agent_telemetry"]
        assert len(telemetry) == 7
        agent_names = [a["agent_name"] for a in telemetry]
        assert "PlannerAgent" in agent_names
        assert "EvidenceAnalysisAgent" in agent_names
        assert "EntityExtractionAgent" in agent_names
        assert "TimelineReconstructionAgent" in agent_names
        assert "CorrelationAgent" in agent_names
        assert "AnomalyDetectionAgent" in agent_names
        assert "LeadGenerationAgent" in agent_names

        # Verify TimelineReconstructionAgent is marked SKIPPED (as in real benchmark execution)
        timeline_agent = next(a for a in telemetry if a["agent_name"] == "TimelineReconstructionAgent")
        assert timeline_agent["status"] == "SKIPPED"

        # Execution logs populated
        assert "execution_logs" in data
        assert len(data["execution_logs"]) > 0

@pytest.mark.asyncio
async def test_cross_case_isolation_and_unauthorized_access():
    """
    Task 6: Test case-level authorization and isolation.
    """
    inv1, inv2 = await get_or_create_test_users()

    # Create a private case owned exclusively by inv2
    async with AsyncSessionLocal() as session:
        priv_case = Case(
            id=str(uuid.uuid4()),
            case_number=f"CASE-PRIV-{uuid.uuid4().hex[:6]}",
            title="Private Case",
            description="Confidential to Inv2",
            status="ACTIVE",
            created_by_id=inv2.id,
            assigned_investigator_id=inv2.id
        )
        session.add(priv_case)
        await session.commit()
        priv_id = priv_case.id

    token_inv1 = JWTService.create_access_token(subject=inv1.id, claims={"role": inv1.role.value})
    headers_inv1 = {"Authorization": f"Bearer {token_inv1}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Inv1 attempting to access Inv2's private case entities -> 403 Forbidden
        res_ent = await client.get(f"/api/cases/{priv_id}/entities", headers=headers_inv1)
        assert res_ent.status_code == 403

        # Inv1 attempting to access Inv2's private case relationships -> 403 Forbidden
        res_rel = await client.get(f"/api/cases/{priv_id}/relationships", headers=headers_inv1)
        assert res_rel.status_code == 403

        # Non-existent case -> 404 Not Found
        fake_id = str(uuid.uuid4())
        res_fake = await client.get(f"/api/cases/{fake_id}/entities", headers=headers_inv1)
        assert res_fake.status_code == 404

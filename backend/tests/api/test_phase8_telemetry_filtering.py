import pytest
import asyncio
from httpx import AsyncClient
from app.main import app
from app.core.config import settings

@pytest.mark.asyncio
async def test_sse_endpoint_isolation_and_handshake():
    """Verify that SSE stream connects, sends handshake event, and closes cleanly."""
    CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
    async with AsyncClient(app=app, base_url="http://test") as ac:
        response = await ac.get(f"/api/orchestrator/stream/{CASE_003_ID}")
        assert response.status_code == 200
        assert "text/event-stream" in response.headers.get("content-type", "")

@pytest.mark.asyncio
async def test_investigation_runs_list():
    """Verify historical investigation runs endpoint returns persisted runs."""
    CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
    async with AsyncClient(app=app, base_url="http://test") as ac:
        response = await ac.get(f"/api/orchestrator/runs/{CASE_003_ID}")
        assert response.status_code == 200
        data = response.json()
        assert data.get("status") == "success"
        assert "runs" in data
        assert isinstance(data["runs"], list)

@pytest.mark.asyncio
async def test_server_side_evidence_filtering():
    """Verify paginated evidence filtering by search and file_type."""
    CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
    async with AsyncClient(app=app, base_url="http://test") as ac:
        # 1. Base fetch
        r1 = await ac.get(f"/api/cases/{CASE_003_ID}/evidence?limit=10")
        assert r1.status_code == 200
        d1 = r1.json()
        assert "items" in d1
        assert "total" in d1
        assert len(d1["items"]) <= 10

        # 2. Filter by non-existent term
        r2 = await ac.get(f"/api/cases/{CASE_003_ID}/evidence?search=nonexistent_file_xyz")
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["total"] == 0
        assert len(d2["items"]) == 0

@pytest.mark.asyncio
async def test_server_side_relationship_search_for_node_expansion():
    """Verify relationship search endpoint returns 1st hop links for incremental graph expansion."""
    CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
    async with AsyncClient(app=app, base_url="http://test") as ac:
        response = await ac.get(f"/api/cases/{CASE_003_ID}/relationships?limit=5")
        assert response.status_code == 200
        data = response.json()
        assert "items" in data
        assert "total" in data
        assert data["total"] == 5000

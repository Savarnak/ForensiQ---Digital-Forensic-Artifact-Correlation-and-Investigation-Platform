import pytest
from httpx import AsyncClient, ASGITransport
from app.core.config import settings
from app.main import app

@pytest.mark.asyncio
async def test_health_check_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ready"
    assert data["service"] == settings.PROJECT_NAME
    assert data["database"]["status"] == "ready"

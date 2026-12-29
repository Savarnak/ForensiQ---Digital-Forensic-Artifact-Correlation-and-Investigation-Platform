"""
M8C.6F.8C — Isolated telemetry, investigation runs, evidence filtering, and
relationship search API tests using ASGITransport and disposable SQLite fixtures.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.auth import get_current_user
from app.core.database import Base, get_db
from app.main import app
from app.models.case import Case, CaseStatus
from app.models.entity import Entity
from app.models.evidence import Evidence
from app.models.relationship import Relationship
from app.models.run import InvestigationRun
from app.models.user import User, UserRole


@pytest_asyncio.fixture
async def telemetry_env(tmp_path: Path):
    db_path = tmp_path / "test_telemetry_m8c6f8c.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id="u-tel-owner",
        username="tel_owner",
        email="tel@local.invalid",
        hashed_password="x",
        role=UserRole.INVESTIGATOR,
    )
    case_id = "case-tel-synth-001"

    async with SessionLocal() as s:
        s.add(owner)
        s.add(
            Case(
                id=case_id,
                case_number="CASE-TEL-SYNTH-001",
                title="Synthetic Telemetry Filtering Case",
                status=CaseStatus.ACTIVE,
                created_by_id=owner.id,
                assigned_investigator_id=owner.id,
            )
        )
        s.add(
            InvestigationRun(
                id="run-tel-1",
                case_id=case_id,
                status="COMPLETED",
                summary="Synthetic run for list verification",
            )
        )
        for i in range(12):
            s.add(
                Evidence(
                    id=f"ev-tel-{i:02d}",
                    case_id=case_id,
                    file_name=f"artifact_{i:02d}.log",
                    file_path=f"synthetic://artifact_{i:02d}.log",
                    file_type="LOG",
                    mime_type="text/plain",
                    file_size_bytes="128",
                )
            )
        for i in range(7):
            s.add(Entity(id=f"ent-tel-src-{i}", case_id=case_id, entity_type="IP", name=f"10.0.0.{i+1}"))
            s.add(Entity(id=f"ent-tel-dst-{i}", case_id=case_id, entity_type="USER", name=f"user_{i+1}"))
            s.add(
                Relationship(
                    id=f"rel-tel-{i}",
                    case_id=case_id,
                    source_entity_id=f"ent-tel-src-{i}",
                    target_entity_id=f"ent-tel-dst-{i}",
                    relationship_type="AUTHENTICATED_AS",
                )
            )
        await s.commit()

    async def _override_get_db():
        async with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_user] = lambda: owner
    try:
        yield case_id
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)
        await engine.dispose()


@pytest.mark.asyncio
async def test_sse_endpoint_isolation_and_handshake(telemetry_env):
    """Verify SSE endpoint returns 200 text/event-stream and emits handshake event cleanly."""
    from starlette.requests import Request
    from app.api.orchestrator import stream_agent_telemetry

    async def _receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    case_id = telemetry_env
    req = Request({"type": "http", "method": "GET", "path": f"/api/orchestrator/stream/{case_id}", "headers": []}, _receive)
    owner = app.dependency_overrides[get_current_user]()
    async for db_sess in app.dependency_overrides[get_db]():
        response = await stream_agent_telemetry(case_id=case_id, request=req, current_user=owner, db=db_sess)
        assert response.status_code == 200
        assert "text/event-stream" in response.media_type
        first_chunk = await response.body_iterator.__anext__()
        chunk_text = first_chunk.decode("utf-8") if isinstance(first_chunk, (bytes, bytearray)) else str(first_chunk)
        assert "connected" in chunk_text.lower() or "data:" in chunk_text.lower()
        await response.body_iterator.aclose()
        break


@pytest.mark.asyncio
async def test_investigation_runs_list(telemetry_env):
    """Verify historical investigation runs endpoint returns persisted runs."""
    case_id = telemetry_env
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get(f"/api/orchestrator/runs/{case_id}")
        assert response.status_code == 200
        data = response.json()
        assert data.get("status") == "success"
        assert isinstance(data.get("runs"), list)
        assert len(data["runs"]) == 1
        assert data["runs"][0]["id"] == "run-tel-1"


@pytest.mark.asyncio
async def test_server_side_evidence_filtering(telemetry_env):
    """Verify paginated evidence filtering by search and limit."""
    case_id = telemetry_env
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r1 = await ac.get(f"/api/cases/{case_id}/evidence?limit=10")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["total"] == 12
        assert len(d1["items"]) == 10

        r2 = await ac.get(f"/api/cases/{case_id}/evidence?search=nonexistent_file_xyz")
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["total"] == 0
        assert len(d2["items"]) == 0


@pytest.mark.asyncio
async def test_server_side_relationship_search_for_node_expansion(telemetry_env):
    """Verify relationship search endpoint returns paginated links for graph expansion."""
    case_id = telemetry_env
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get(f"/api/cases/{case_id}/relationships?limit=5")
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 7
        assert len(data["items"]) == 5

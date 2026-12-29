"""
M8C.6F.8B — Targeted regression test for orchestrator.py:314-316 NameError fix.

Verifies POST /api/orchestrator/run/{case_id} returns `case_profile`, `llm_used`,
and `anomalies_count` without crashing after DB commit.
Uses a disposable temporary SQLite DB and zero external services.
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
from app.models.evidence import Evidence
from app.models.user import User, UserRole


@pytest_asyncio.fixture
async def orch_env(tmp_path: Path):
    db_path = tmp_path / "test_orch_m8c6f8b.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id="u-orch-owner",
        username="orch_owner",
        email="orch@local.invalid",
        hashed_password="x",
        role=UserRole.INVESTIGATOR,
    )
    ev_file = tmp_path / "chat.txt"
    ev_file.write_text("@CyberHawk contacted @NightOwl on 2026-08-10T14:00:00Z.", encoding="utf-8")

    async with SessionLocal() as s:
        s.add(owner)
        s.add(
            Case(
                id="case-orch-generic",
                case_number="CASE-ORCH-GEN-001",
                title="Generic Orchestrator Regression Case",
                status=CaseStatus.ACTIVE,
                created_by_id=owner.id,
                assigned_investigator_id=owner.id,
            )
        )
        s.add(
            Evidence(
                id="ev-orch-1",
                case_id="case-orch-generic",
                file_name="chat.txt",
                file_path=str(ev_file),
                file_type="CHAT_LOG",
                mime_type="text/plain",
                file_size_bytes=str(ev_file.stat().st_size),
            )
        )
        await s.commit()

    async def _override_get_db():
        async with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_user] = lambda: owner
    try:
        yield
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)
        await engine.dispose()


@pytest.mark.asyncio
async def test_run_orchestrator_returns_resolved_case_profile_without_name_error(orch_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.post("/api/orchestrator/run/case-orch-generic")

    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "success"
    assert "case_profile" in data
    assert "llm_used" in data
    assert isinstance(data["anomalies_count"], int)
    assert data["investigation_run"]["status"] == "COMPLETED"

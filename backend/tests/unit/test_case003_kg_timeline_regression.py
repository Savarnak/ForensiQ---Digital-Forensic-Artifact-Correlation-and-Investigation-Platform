import hashlib
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.cases import router as cases_router
from app.api.timeline import router as timeline_router
from app.core.database import Base, get_db

app = FastAPI()
app.include_router(cases_router, prefix="/api")
app.include_router(timeline_router, prefix="/api")
from app.core.auth import get_current_user
from app.models.user import User
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.entity import Entity
from app.models.relationship import Relationship
from app.services.evidence_service import EvidenceService


@pytest.fixture
async def db_session(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'test_kg_timeline.db'}", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async_session = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_linux_case_entities_and_relationships_prefer_postgres(db_session):
    owner = User(id="u1", username="owner", email="owner@example.com", hashed_password="x", role="INVESTIGATOR")
    case = Case(id="c1", case_number="CASE-2026-UBUNTU-BENCHMARK-003", title="Linux Case", created_by_id="u1")
    ev = Evidence(id="ev1", case_id="c1", file_name="auth.log", file_path="/nonexistent/auth.log", file_type="LOG")
    ent1 = Entity(id="e1", case_id="c1", entity_type="USER", name="root", identifier="root")
    ent2 = Entity(id="e2", case_id="c1", entity_type="IP", name="10.0.0.5", identifier="10.0.0.5")
    rel = Relationship(
        id="r1",
        case_id="c1",
        source_entity_id="e1",
        target_entity_id="e2",
        relationship_type="CONNECTED_FROM",
    )
    db_session.add_all([owner, case, ev, ent1, ent2, rel])
    await db_session.commit()

    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: owner
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            ent_resp = await client.get("/api/cases/c1/entities")
            assert ent_resp.status_code == 200
            assert ent_resp.json()["total"] == 2

            rel_resp = await client.get("/api/cases/c1/relationships")
            assert rel_resp.status_code == 200
            assert rel_resp.json()["total"] == 1
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_empty_db_triggers_fallback_and_auth_enforced(db_session):
    owner = User(id="u1", username="owner", email="owner@example.com", hashed_password="x", role="INVESTIGATOR")
    other = User(id="u2", username="other", email="other@example.com", hashed_password="x", role="INVESTIGATOR")
    case = Case(id="c2", case_number="CASE-2026-UBUNTU-BENCHMARK-003", title="Empty DB Case", created_by_id="u1")
    db_session.add_all([owner, other, case])
    await db_session.commit()

    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: other
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            missing_resp = await client.get("/api/cases/nonexistent-case/entities")
            assert missing_resp.status_code == 404

        app.dependency_overrides[get_current_user] = lambda: owner
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            ent_resp = await client.get("/api/cases/c2/entities")
            assert ent_resp.status_code == 200
            assert ent_resp.json()["total"] == 0
            assert ent_resp.json().get("is_evidence_verified") is True
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_timeline_s3_retrieval_and_error_handling(db_session, tmp_path, monkeypatch):
    owner = User(id="u1", username="owner", email="owner@example.com", hashed_password="x", role="INVESTIGATOR")
    case = Case(id="c3", case_number="CASE-2026-UBUNTU-BENCHMARK-003", title="Timeline S3 Case", created_by_id="u1")
    log_file = tmp_path / "auth.log"
    log_content = "Sep 11 09:12:01 ubuntu sshd[1200]: Accepted password for student from 10.0.0.5 port 22 ssh2\n"
    log_bytes = log_content.encode("utf-8")
    log_file.write_bytes(log_bytes)
    good_hash = hashlib.sha256(log_bytes).hexdigest()

    ev = Evidence(id="ev3", case_id="c3", file_name="auth.log", file_path=str(log_file), file_type="LOG", hash_sha256=good_hash)
    db_session.add_all([owner, case, ev])
    await db_session.commit()

    monkeypatch.setattr(EvidenceService, "resolve_accessible_path", staticmethod(lambda *a, **kw: str(log_file)))
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: owner
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            ok_resp = await client.get("/api/cases/c3/timeline")
            assert ok_resp.status_code == 200
            assert len(ok_resp.json()["timeline"]) == 1

            # Missing S3 object -> 503 instead of silent empty timeline
            monkeypatch.setattr(EvidenceService, "resolve_accessible_path", staticmethod(lambda *a, **kw: None))
            err_resp = await client.get("/api/cases/c3/timeline")
            assert err_resp.status_code == 503

            # Hash mismatch -> 503
            monkeypatch.setattr(EvidenceService, "resolve_accessible_path", staticmethod(lambda *a, **kw: str(log_file)))
            ev.hash_sha256 = "0" * 64
            await db_session.commit()
            hash_resp = await client.get("/api/cases/c3/timeline")
            assert hash_resp.status_code == 503
    finally:
        app.dependency_overrides.clear()
